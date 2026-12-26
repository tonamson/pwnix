# Pwnix — Chế độ giao diện Đơn giản / Chuyên sâu (Simple / Advanced UI mode)

Status: proposed, awaiting approval
Date: 2026-12-25

## Intent & why

End-users of pwnix are overwhelmed. The navigation exposes **25 top-level
items + 11 Settings sub-pages**, most of which are deep operator/technical
tools a day-to-day user never touches. The user's words: the interface is
"rối quá" (too cluttered) and has "nhiều cái tao thực sự không hiểu nó làm
gì" (many things they genuinely don't understand). They want it **simple and
easy to understand**.

Add a global UI mode:

- **Đơn giản (Simple)** — shows only the handful of pages end-users use
  daily, with plain-language labels and a one-line description of what each
  does; everything else is tucked away.
- **Chuyên sâu (Advanced)** — restores today's full UI for operators.

The preference is remembered per browser, a toggle is always visible, and
**nothing is removed** — every page stays reachable and searchable.

## Goals

- A persistent, always-visible toggle (Đơn giản ⇄ Chuyên sâu).
- Simple mode:
  - Navigation (desktop rail + the "All pages" directory) shows only **core**
    items.
  - Core items use **plain-language labels** and each carries a **short
    description** of what it does, shown in the directory.
  - Advanced items are tucked under a collapsed "Nâng cao" disclosure, still
    reachable and still matched by the directory search box.
- Preference persisted in `localStorage`, synced across tabs — mirrors the
  existing theme-preference mechanism.
- Full EN + VI i18n, no em/en dashes (repo convention, enforced by tests).
- TDD: pure logic unit-tested with `node --test`.

## Non-goals (this PR)

- Trimming panels/content **inside** individual pages. That continues as
  follow-up PRs, reusing the repo's existing `<details>` "Advanced" pattern,
  gated by this same mode.
- Any backend or per-account server-side storage.
- Removing or disabling any route, page, or backend capability.

## Anti-goals

- Any page becoming unreachable in Simple mode.
- Switching modes losing the user's place or forcing a reload.
- An operator stuck in Simple mode with no obvious way back out.

## Core vs Advanced split

**Core** (visible in Simple mode), with proposed plain labels + descriptions:

| Route | Plain label (VI / EN) | One-line description |
|-------|-----------------------|----------------------|
| `/` | Tổng quan / Overview | Việc cần bạn xử lý và những gì đang chạy. |
| `/engagements` | Dự án / Projects | Các dự án kiểm thử: phạm vi, trao đổi và lần chạy. |
| `/campaigns` | Chiến dịch / Campaigns | Chạy một đợt kiểm thử bằng cách trò chuyện, từ đề bài đến kết quả. |
| `/findings` | Lỗ hổng tìm được / Findings | Các lỗ hổng đã phát hiện kèm bằng chứng. |
| `/approvals` | Chờ bạn duyệt / Approvals | Duyệt hoặc từ chối các hành động đang chờ. |
| `/reports` | Báo cáo / Reports | Báo cáo và ảnh chụp kết quả của mỗi lần chạy. |

**Advanced** (hidden in Simple, shown in Chuyên sâu): everything else — Runs,
Impact, Sessions/C2, Cloud, Playbooks, Topology, Vault, Research, Policy,
Curator, Crypto, Stats, CVE Library, Logs, System, AI providers, and all
`Settings/*`.

(Exact wording stays within the i18n parity rules; table above is the intent,
builder may refine microcopy.)

## Approaches considered

- **A. Nav reorg only, no mode.** Rejected: the user explicitly chose a mode.
- **B. Per-page density trimming only.** Already partly done per page
  (RateLimits, Settings, engagement form, CVE library all lead with plain
  fields and hide the rest behind `<details>`). Good, but it does nothing for
  the global nav clutter. Continues as follow-ups under the new mode.
- **C. Global Simple/Advanced mode (chosen).** A persisted UI mode that
  controls navigation visibility and labelling now, and page density later.
  Mirrors the proven theme-preference mechanism. Reversible, nothing deleted.

## How it's built (builder calls, on existing patterns)

1. **Preference module** `lib/ui-mode.mjs` (pure, unit-testable):
   `UiMode = 'simple' | 'advanced'`, `UI_MODE_STORAGE_KEY = 'rt_ui_mode'`,
   `UI_MODE_EVENT = 'rt-ui-mode-changed'`, `DEFAULT_UI_MODE`, `isUiMode`,
   `getStoredUiMode`, `setUiMode` (writes localStorage + dispatches the event).
   Mirrors `lib/theme.ts` / `lib/theme-sync.mjs`. Kept in `.mjs` so
   `node --test` can import it directly.

2. **Nav tiering + metadata** in `components/Sidebar.tsx`: add
   `tier?: 'core' | 'advanced'` and `descKey?: string` to `NavItem`; mark the
   six core items `tier: 'core'` with a `descKey`. Keep a pure
   `filterNavByMode(groups, mode)` helper in `lib/ui-mode.mjs` (operates on
   plain group/item data) that returns `{coreGroups, advancedItems}` so it is
   testable without React; `Sidebar` calls it.

3. **Shared mode hook** `components/use-ui-mode.ts`: a small
   `useUiMode()` returning `[mode, setMode]`, subscribing to `UI_MODE_EVENT`
   and `storage` (same pattern as `ThemeToggle`). Used by `Sidebar`,
   `ModeToggle`, and later by pages — one source of truth, no prop-drilling.

4. **Toggle** `components/ModeToggle.tsx`: mirrors `ThemeToggle`; a button
   that flips simple⇄advanced with an icon + label. Placed in `Topbar`
   top-right, before `ThemeToggle`, so it is visible on every page, desktop
   and mobile.

5. **Sidebar behaviour**:
   - Rail (desktop): Simple → core items only, plus a muted "Nâng cao" button
     at the bottom that opens the directory to the advanced group. Advanced →
     today's behaviour.
   - Directory modal ("All pages", Ctrl/⌘K): Simple → core items shown with
     their descriptions, plus one collapsed `<details>` "Nâng cao" group
     holding every advanced item. The search box always matches across
     **everything**, both modes, so nothing is ever unreachable. Advanced →
     today's full behaviour.

6. **Hydration**: server renders `DEFAULT_UI_MODE`; client syncs from storage
   on mount (same as `ThemeToggle`). Only a minor first-paint nav flash; no
   pre-hydration script needed for a first cut.

7. **i18n** (en + vi, translated, no dashes): `Shell.modeSimple`,
   `Shell.modeAdvanced`, `Shell.modeSwitchTo` (aria), `Nav.groupAdvanced`
   ("Nâng cao"), plus a `descKey` per core item under `Nav`.

8. **Tests (TDD, `node --test`)** `tests/ui-mode.test.mjs`:
   - default mode is as decided; `isUiMode` validates.
   - `filterNavByMode` returns exactly the six core items in simple mode and
     the full set in advanced; advanced remainder is non-empty.
   - `Sidebar.tsx` marks those six `tier: 'core'`, gives each a `descKey`, and
     imports/uses `filterNavByMode`.
   - `Topbar.tsx` renders `ModeToggle`.
   - i18n parity for every new key (present in en + vi, translated, no
     em/en dashes) — same assertions as `settings-enduser.test.mjs`.

## The one decision for the user

**Default mode on a fresh browser — Simple or Advanced?**

- *Default Simple*: cleanest for end-users and matches the goal; operators
  flip to Advanced once and it sticks. Risk: an operator's very first load
  hides most tools until they toggle.
- *Default Advanced*: nothing changes for existing users; end-users must find
  the toggle to get the clean view.

Recommendation: **Default Simple** — the whole point is an end-user-first
clean UI, and the toggle is prominent and sticky.

## What's left to the builder

- Final icon for the toggle and exact microcopy, within the parity rules.
- Whether to also add a one-line description under core items **in the rail**
  (tooltip) or only in the directory. Recommend: directory shows descriptions;
  rail keeps the short label + tooltip.

## Follow-ups (later PRs, same mode)

- Gate each page's existing/added "Advanced" `<details>` content on the mode,
  so Simple mode also lightens the **inside** of core pages.
- Plain-language pass on remaining core-page headings/labels.
