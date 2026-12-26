# Pwnix — Findings & Approvals redesign (professional + easy to use)

Status: proposed, awaiting approval
Date: 2026-12-26

## Intent & why

Two of the six daily pages are dense and jargon-heavy. The owner wants them
"chuyên nghiệp và dễ dùng": clear layout, tidy approve/deny and evidence
viewing, plain language. Keep every capability; lead with the user's job and
tuck expert detail away.

## Shared principles

- **Lead with the task, hide the expert detail.** The core of each page (what
  it is, the decision/action) is always visible; dense technical blocks move
  under a clearly labelled "Chi tiết kỹ thuật / Technical details" disclosure,
  collapsed by default and gated on the Simple/Advanced mode (reuse
  `useUiMode`): Simple keeps it collapsed, Advanced can default it open.
- **Sensible defaults** so users don't configure to see anything.
- **Plain-language labels + natural microcopy** (EN + VI, no jargon, no dashes).
- **Reuse shared UI** (`Card`, `Table`, `Badge`, `EmptyState`, `Modal`,
  `Tabs`) for a consistent, professional look.
- **Presentation layer only — no backend/API changes.** (Where a value is an
  opaque code today, we relabel/link it, not resolve it server-side.)

## Findings page (read-only review)

Today: you must pick an engagement AND a run before anything shows; three
dropdowns (severity / status / verification policy); confidence shown as a raw
number (e.g. 0.82); CWE/CVE/ATT&CK shown as bare ID strings; evidence table
shows a raw artifact UUID under "File" and an unexplained "Trust".

Proposed:
- **No hard gate.** Auto-select the most recent engagement and "All runs" so
  findings show immediately; keep engagement/run as a compact selector up top.
- **One primary filter:** severity quick-chips (Tất cả / Nghiêm trọng / Cao /
  Trung bình / Thấp) + a search box. Status and verification-policy filters
  move under "Bộ lọc nâng cao".
- **Clean list (shared `Table`):** Lỗ hổng · Mức độ · Trạng thái · Tài sản ảnh
  hưởng · Độ tin cậy shown as Cao/Trung bình/Thấp (mapped from the number,
  client-side), not a bare decimal.
- **Detail panel (side `Modal`/drawer):** summary, impact and remediation in
  plain language first; then a "Tham chiếu kỹ thuật" section with CWE/CVE/
  ATT&CK as labelled outbound links (cwe.mitre.org / cve.org / attack.mitre.org)
  and the evidence table with "File" → "Tài liệu/Artifact" and a plain-language
  Trust (Đã xác minh / Suy ra / Chưa xác minh); raw IDs and JSON stay under the
  technical disclosure.
- **Friendly empty state** explaining what the page shows and how to get a
  finding (run a campaign).

## Approvals page (decide pending actions)

Today: a 14-row detail grid of mostly raw IDs/hashes; the proposed-action
summary dumps the full L3 gateway policy, exact argv, scope rules, matched rule
IDs, resolved IPs and seven rate-cap numbers plus raw JSON by default; the same
metadata is duplicated in the list and the detail; there are two separate
approve/deny code paths.

Proposed:
- **Pending first.** Each item leads with a plain description of the proposed
  action, a plain-language risk, and prominent **Approve / Deny**.
- **Decision-first detail:** "Đề xuất hành động" in plain words + Approve/Deny
  with an optional reason. Everything technical (L3 gateway, exact command,
  scope rules, resolved IPs, rate caps, hashes, raw IDs, raw JSON) collapses
  under one "Chi tiết kỹ thuật" disclosure (closed in Simple; may default open
  in Advanced).
- **De-duplicate** the list vs detail fields: list = description + risk +
  status + expiry; detail = action summary + decision + technical disclosure.
- **One approve/deny path.** Unify the two implementations
  (`ApprovalsClient.decide` and `ApprovalList`'s inline decide) into the
  `ConfirmDialog` + toast path for consistent behaviour.
- **Plain labels + glossary tooltips** for the unavoidable terms (approval
  level, approval kind, etc.); friendly "Không có gì chờ duyệt" empty state.

## Approaches considered

- **A. Restyle only (CSS/labels).** Cheapest, but leaves the gating, the
  dropdown overload and the technical dumps in users' faces. Rejected.
- **B. Reorganise layout + plain language + hide technical behind a disclosure
  gated on Simple/Advanced (chosen).** Addresses the real pain, reuses the mode
  we just shipped, nothing removed, no backend change.
- **C. Role-specific rebuild.** Too big; not needed when B meets the goal.

## Scope & caveats

- Presentation layer only; no API/schema/backend change.
- CWE/CVE/ATT&CK are shown as labelled outbound links, not resolved to names
  (that would need a backend lookup — flagged as a possible later item).
- Unifying the two approve/deny paths is a small refactor inside the Approvals
  PR.
- Each page ships as its own small PR, TDD where behaviour is testable, merged
  when the fast gate is green.

## Order

Findings first (read-only, lower risk), then Approvals (has the
approve/deny refactor).
