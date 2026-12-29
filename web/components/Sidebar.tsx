'use client';

import {useId, useRef, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {Input, Modal} from '@/components/ui';
import {partitionNav} from '@/lib/ui-mode.mjs';
import {useUiMode} from './use-ui-mode';

export type NavIconName =
  | 'dashboard'
  | 'engagements'
  | 'campaigns'
  | 'runs'
  | 'playbooks'
  | 'topology'
  | 'vault'
  | 'findings'
  | 'impact'
  | 'research'
  | 'approvals'
  | 'policy'
  | 'reports'
  | 'stats'
  | 'logs'
  | 'cveLibrary'
  | 'curator'
  | 'providers'
  | 'crypto'
  | 'sessions'
  | 'cloud'
  | 'system'
  | 'settings';

export interface NavItem {
  href: string;
  labelKey: string;
  icon: NavIconName;
  exact?: boolean;
  matchPrefix?: string;
  // Core items stay visible in the Simple view; everything else moves to
  // "Advanced". Core items carry a plain-language label and a short
  // description so the Simple view explains itself.
  tier?: 'core' | 'advanced';
  simpleLabelKey?: string;
  descKey?: string;
  // Position in the Simple-view rail. Core items are shown in this order so the
  // rail follows the user's workflow (target → provider → attack → results)
  // regardless of which nav group each page lives in.
  coreOrder?: number;
}

export interface NavGroup {
  key: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    key: 'overview',
    items: [
      {
        href: '/',
        labelKey: 'dashboard',
        icon: 'dashboard',
        exact: true,
        tier: 'core',
        simpleLabelKey: 'simpleDashboard',
        descKey: 'descDashboard',
        coreOrder: 1,
      },
      {
        href: '/engagements',
        labelKey: 'engagements',
        icon: 'engagements',
        tier: 'core',
        simpleLabelKey: 'simpleEngagements',
        descKey: 'descEngagements',
        coreOrder: 2,
      },
      {href: '/approvals', labelKey: 'approvals', icon: 'approvals'},
      {href: '/stats', labelKey: 'stats', icon: 'stats'},
      {href: '/system', labelKey: 'system', icon: 'system'},
    ],
  },
  {
    key: 'campaigns',
    items: [
      {
        href: '/campaigns',
        labelKey: 'campaigns',
        icon: 'campaigns',
        tier: 'core',
        simpleLabelKey: 'simpleCampaigns',
        descKey: 'descCampaigns',
        coreOrder: 4,
      },
      {href: '/campaigns/new', labelKey: 'newCampaign', icon: 'campaigns'},
      {href: '/playbooks', labelKey: 'playbooks', icon: 'playbooks'},
    ],
  },
  {
    key: 'operations',
    items: [
      {href: '/runs', labelKey: 'runs', icon: 'runs'},
      {href: '/sessions', labelKey: 'sessionsC2', icon: 'sessions'},
      {href: '/cloud', labelKey: 'cloud', icon: 'cloud'},
      {href: '/crypto', labelKey: 'crypto', icon: 'crypto', matchPrefix: '/crypto'},
      {href: '/impact', labelKey: 'impact', icon: 'impact'},
    ],
  },
  {
    key: 'evidence',
    items: [
      {
        href: '/findings',
        labelKey: 'findings',
        icon: 'findings',
        tier: 'core',
        simpleLabelKey: 'simpleFindings',
        descKey: 'descFindings',
        coreOrder: 5,
      },
      {
        href: '/reports',
        labelKey: 'reports',
        icon: 'reports',
        tier: 'core',
        simpleLabelKey: 'simpleReports',
        descKey: 'descReports',
        coreOrder: 7,
      },
      {href: '/partner', labelKey: 'partner', icon: 'engagements'},
      {href: '/attack-coverage', labelKey: 'attackCoverage', icon: 'findings'},
      {href: '/logs', labelKey: 'logs', icon: 'logs'},
    ],
  },
  {
    key: 'target',
    items: [
      {
        href: '/topology',
        labelKey: 'topology',
        icon: 'topology',
        tier: 'core',
        simpleLabelKey: 'simpleTopology',
        descKey: 'descTopology',
        coreOrder: 6,
      },
      {
        href: '/providers',
        labelKey: 'providers',
        icon: 'providers',
        tier: 'core',
        simpleLabelKey: 'simpleProviders',
        descKey: 'descProviders',
        coreOrder: 3,
      },
      {href: '/vault', labelKey: 'vault', icon: 'vault'},
      {href: '/policy', labelKey: 'policy', icon: 'policy'},
    ],
  },
  {
    key: 'knowledge',
    items: [
      {href: '/cve-library', labelKey: 'cveLibrary', icon: 'cveLibrary'},
      {href: '/curator', labelKey: 'curator', icon: 'curator'},
      {href: '/research', labelKey: 'research', icon: 'research'},
    ],
  },
  {
    key: 'settings',
    items: [
      {
        href: '/settings/general',
        labelKey: 'settings',
        icon: 'settings',
        matchPrefix: '/settings',
      },
    ],
  },
];

export function isNavItemActive(pathname: string, item: NavItem): boolean {
  const normalized = pathname || '/';
  if (item.exact) return normalized === item.href;
  const base = item.matchPrefix ?? item.href;
  if (base === '/') return normalized === '/';
  return normalized === base || normalized.startsWith(`${base}/`);
}

// The Settings parent entry matches every /settings/* route while the Lab and
// Cloud entries match their own prefix. Pick the most specific match (exact
// match first, then the longest matched prefix) so only one nav item is
// highlighted at a time.
export function activeNavHref(pathname: string): string {
  const normalized = pathname || '/';
  let bestHref = '';
  let bestScore = -1;
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      if (!isNavItemActive(pathname, item)) continue;
      const base = item.matchPrefix ?? item.href;
      const exact = Boolean(item.exact) || normalized === item.href;
      const score = (exact ? 100000 : 0) + base.length;
      if (score > bestScore) {
        bestScore = score;
        bestHref = item.href;
      }
    }
  }
  return bestHref;
}

export interface ActiveNavMatch {
  group: NavGroup;
  item: NavItem;
}

export function matchNavItem(pathname: string): ActiveNavMatch | null {
  const active = activeNavHref(pathname);
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      if (item.href === active) return {group, item};
    }
  }
  return null;
}

function NavIcon({name}: {name: NavIconName}) {
  const common = {
    className: 'h-4 w-4 shrink-0',
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.8,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true,
  };
  switch (name) {
    case 'dashboard':
      return (
        <svg {...common}>
          <rect x="3" y="3" width="7" height="7" rx="1.5" />
          <rect x="14" y="3" width="7" height="7" rx="1.5" />
          <rect x="3" y="14" width="7" height="7" rx="1.5" />
          <rect x="14" y="14" width="7" height="7" rx="1.5" />
        </svg>
      );
    case 'campaigns':
      return (
        <svg {...common}>
          <path d="M5 21V4" />
          <path d="M5 4h11l-2 4 2 4H5" />
          <circle cx="5" cy="21" r="1" />
        </svg>
      );
    case 'engagements':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8" />
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
        </svg>
      );
    case 'runs':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M10 8.5l5 3.5-5 3.5z" />
        </svg>
      );
    case 'playbooks':
      return (
        <svg {...common}>
          <path d="M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z" />
          <path d="M8 4v13a3 3 0 0 0 3 3M12 9h4M12 13h4" />
        </svg>
      );
    case 'topology':
      return (
        <svg {...common}>
          <circle cx="5" cy="6" r="2" />
          <circle cx="19" cy="6" r="2" />
          <circle cx="12" cy="18" r="2" />
          <path d="M6.5 7.5L11 16M17.5 7.5L13 16M7 6h10" />
        </svg>
      );
    case 'vault':
      return (
        <svg {...common}>
          <rect x="4" y="3" width="16" height="18" rx="2" />
          <circle cx="12" cy="11" r="3" />
          <path d="M12 14v4M9 21h6" />
        </svg>
      );
    case 'findings':
      return (
        <svg {...common}>
          <path d="M12 3l9 16H3z" />
          <path d="M12 9v5M12 17h.01" />
        </svg>
      );
    case 'impact':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8" />
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v4M12 18v4M2 12h4M18 12h4" />
        </svg>
      );
    case 'research':
      return (
        <svg {...common}>
          <path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3" />
          <path d="M8 15h8M11 11l-1 4M13 11l1 4" />
        </svg>
      );
    case 'policy':
      return (
        <svg {...common}>
          <path d="M6 3h9l3 3v15H6z" />
          <path d="M9 10h6M9 14h6M9 18h3" />
        </svg>
      );
    case 'approvals':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="9" />
          <path d="M8 12.5l2.5 2.5L16 9.5" />
        </svg>
      );
    case 'reports':
      return (
        <svg {...common}>
          <path d="M7 3h7l4 4v14H7z" />
          <path d="M14 3v4h4M10 12h5M10 16h5" />
        </svg>
      );
    case 'stats':
      return (
        <svg {...common}>
          <path d="M4 20V10M10 20V4M16 20v-7M22 20H2" />
        </svg>
      );
    case 'logs':
      return (
        <svg {...common}>
          <path d="M4 6h16M4 12h16M4 18h10" />
        </svg>
      );
    case 'cveLibrary':
      return (
        <svg {...common}>
          <path d="M5 4h11a3 3 0 013 3v13H8a3 3 0 01-3-3z" />
          <path d="M5 17a3 3 0 013-3h11M9 8h6M9 11h4" />
        </svg>
      );
    case 'curator':
      return (
        <svg {...common}>
          <path d="M4 7h10M4 12h7M4 17h9" />
          <path d="M17 3l1.2 2.8L21 7l-2.8 1.2L17 11l-1.2-2.8L13 7l2.8-1.2z" />
          <path d="M18 15l.8 1.7L20.5 18l-1.7.8L18 20.5l-.8-1.7L15.5 18l1.7-.8z" />
        </svg>
      );
    case 'crypto':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8" />
          <path d="M12 4v3M12 17v3M4 12h3M17 12h3" />
          <path d="M9.5 14.5L14.5 9.5M9.5 9.5l5 5" />
        </svg>
      );
    case 'providers':
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="6" rx="2" />
          <rect x="3" y="14" width="18" height="6" rx="2" />
          <path d="M7 7h.01M7 17h.01M11 7h6M11 17h6" />
        </svg>
      );
    case 'sessions':
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="12" rx="2" />
          <path d="M7 9l2.5 2L7 13M12 13h5M8 20h8M12 16v4" />
        </svg>
      );
    case 'cloud':
      return (
        <svg {...common}>
          <path d="M7 18h10a4 4 0 0 0 .8-7.9A5.5 5.5 0 0 0 7.2 9 4.5 4.5 0 0 0 7 18z" />
        </svg>
      );
    case 'system':
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="16" rx="2" />
          <path d="M6 12h3l1.5-3 3 6L15 12h3" />
        </svg>
      );
    case 'settings':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M2 12h3M19 12h3M4.9 19.1L7 17M17 7l2.1-2.1" />
        </svg>
      );
  }
}

const SHORTCUTS = ['dashboard', 'engagements', 'runs', 'findings', 'approvals', 'reports', 'settings'];
const RAIL_ITEMS = NAV_GROUPS.flatMap((group) => group.items)
  .filter((item) => SHORTCUTS.includes(item.labelKey));
// The Simple view rail is exactly the core items, in nav order.
const CORE_ITEMS = NAV_GROUPS.flatMap((group) => group.items)
  .filter((item) => item.tier === 'core')
  .sort((a, b) => (a.coreOrder ?? 99) - (b.coreOrder ?? 99));
const SHORT_LABELS: Record<string, string> = {
  dashboard: 'overviewShort',
  engagements: 'engagementsShort',
};

function normalizeSearch(value: string) {
  return value.toLowerCase().normalize('NFD').replace(/\p{M}/gu, '').replaceAll('đ', 'd').trim();
}

function DirectoryLink({
  item,
  active,
  simple,
  onClose,
  withDescription,
}: {
  item: NavItem;
  active: string;
  // Use the plain-language label (Simple view). Advanced view keeps the
  // original label untouched.
  simple: boolean;
  onClose: () => void;
  withDescription: boolean;
}) {
  const t = useTranslations('Nav');
  const label = simple && item.simpleLabelKey ? t(item.simpleLabelKey) : t(item.labelKey);
  const description = withDescription && item.descKey ? t(item.descKey) : null;
  return (
    <Link
      href={item.href}
      onClick={onClose}
      aria-current={active === item.href ? 'page' : undefined}
      className="flex min-h-11 items-start gap-3 rounded-none border border-border/60 bg-surface-2/40 px-3 py-2 transition-colors hover:border-border hover:bg-surface-2 focus-visible:-outline-offset-2 aria-[current=page]:border-primary/40 aria-[current=page]:bg-primary/10 aria-[current=page]:text-primary"
    >
      <NavIcon name={item.icon} />
      <span className="min-w-0">
        <span className="block">{label}</span>
        {description && <span className="block text-xs text-muted">{description}</span>}
      </span>
    </Link>
  );
}

function Directory({
  active,
  mode,
  onClose,
}: {
  active: string;
  mode: 'simple' | 'advanced';
  onClose: () => void;
}) {
  const t = useTranslations('Nav');
  const id = useId();
  const search = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const filter = normalizeSearch(query);
  const searching = filter.length > 0;

  const matches = (item: NavItem, groupKey: string) =>
    normalizeSearch(
      `${t(item.labelKey)} ${item.simpleLabelKey ? t(item.simpleLabelKey) : ''} ${
        item.descKey ? t(item.descKey) : ''
      } ${t(groupKey)} ${item.href}`,
    ).includes(filter);

  // Search always spans every page, in either mode, so nothing is unreachable.
  const searchGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => matches(item, group.key)),
  })).filter((group) => group.items.length);

  // Simple view (no query): core pages up front with their descriptions, the
  // rest tucked into a collapsed "Advanced" group.
  const {groups: coreGroups, advanced} = partitionNav(NAV_GROUPS, mode);
  const simpleView = mode === 'simple' && !searching;
  const simpleLabels = mode === 'simple';
  // If the page you're on lives under Advanced, open that group so the active
  // item is visible rather than hidden inside a collapsed section.
  const activeInAdvanced = advanced.some((item) => item.href === active);

  return (
    <Modal
      open
      onClose={onClose}
      title={t('navigation')}
      closeLabel={t('closeMenu')}
      initialFocusRef={search}
      size="lg"
    >
      <Input
        ref={search}
        type="search"
        placeholder={t('findPage')}
        aria-label={t('findPage')}
        value={query}
        onChange={(event) => setQuery(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === 'Enter' && !event.nativeEvent.isComposing) {
            document.getElementById(id)?.querySelector('a')?.click();
          }
        }}
      />
      <nav id={id} aria-label={t('navigation')} className="mt-4 max-h-[55dvh] space-y-4 overflow-y-auto">
        {searching && !searchGroups.length && (
          <p role="status" className="py-4 text-muted">{t('noPages')}</p>
        )}
        {(searching ? searchGroups : coreGroups).map((group) => {
          const headingId = `${id}-${group.key}`;
          const groupHasActive = group.items.some((item) => item.href === active);
          const expanded = searching || groupHasActive || simpleView;
          return (
            <details
              key={group.key}
              open={expanded}
              className="rounded-none border border-border/60 bg-surface-2/30"
              data-nav-group={group.key}
            >
              <summary
                id={headingId}
                className="cursor-pointer select-none px-3 py-2 font-mono text-xs uppercase tracking-wider text-muted"
              >
                {t(group.key)}
              </summary>
              <div role="group" aria-labelledby={headingId} className="grid gap-1 p-1 sm:grid-cols-2">
                {group.items.map((item) => (
                  <DirectoryLink
                    key={item.href}
                    item={item}
                    active={active}
                    simple={simpleLabels}
                    onClose={onClose}
                    withDescription={simpleView}
                  />
                ))}
              </div>
            </details>
          );
        })}
        {simpleView && advanced.length > 0 && (
          <details open={activeInAdvanced} className="rounded-none border border-border bg-surface-2/40">
            <summary className="cursor-pointer select-none px-3 py-2 font-mono text-xs uppercase tracking-wider text-muted">
              {t('groupAdvanced')}
            </summary>
            <div className="grid gap-1 px-1 pb-2 sm:grid-cols-2">
              {advanced.map((item) => (
                <DirectoryLink
                  key={item.href}
                  item={item}
                  active={active}
                  simple={simpleLabels}
                  onClose={onClose}
                  withDescription={false}
                />
              ))}
            </div>
          </details>
        )}
      </nav>
    </Modal>
  );
}

export default function Sidebar({
  open,
  onOpen,
  onClose,
}: {
  open: boolean;
  onOpen: () => void;
  onClose: () => void;
}) {
  const t = useTranslations('Nav');
  const [mode] = useUiMode();
  const active = activeNavHref(usePathname() ?? '/');
  const railItems = mode === 'simple' ? CORE_ITEMS : RAIL_ITEMS;
  const inDirectory = !railItems.some((item) => item.href === active);

  return (
    <>
      <aside id="app-sidebar-desktop" className="pwnix-rail hidden lg:flex">
        <nav aria-label={t('navigation')} className="flex min-h-0 flex-1 flex-col gap-1 overflow-y-auto px-2 py-4">
          <button
            type="button"
            aria-haspopup="dialog"
            aria-expanded={open}
            aria-keyshortcuts="Control+k Meta+k"
            title={`${t('openMenu')} (Ctrl / ⌘ K)`}
            // Keep this a persistent search-like box: the bg-surface-2 utility
            // overrides the rail selected background, so set a readable text
            // color here (otherwise the selected state paints near-black
            // --primary-foreground text on the dark surface). Selection shows
            // as an orange label + border instead.
            className="rail-item mb-2 border border-border bg-surface-2 text-text data-[selected=true]:border-primary data-[selected=true]:bg-surface-2 data-[selected=true]:text-primary"
            data-selected={inDirectory || open}
            aria-label={t('allPages')}
            onClick={onOpen}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
              <circle cx="10" cy="10" r="6.5" />
              <path d="m15 15 6 6" />
            </svg>
            {t('allPages')}
          </button>
          {railItems.map((item) => {
            // Simple view prefers the plain-language label; Advanced view keeps
            // the existing short label so nothing changes there.
            const labelKey =
              mode === 'simple'
                ? item.simpleLabelKey ?? SHORT_LABELS[item.labelKey] ?? item.labelKey
                : SHORT_LABELS[item.labelKey] ?? item.labelKey;
            return (
              <Link
                key={item.href}
                href={item.href}
                title={item.simpleLabelKey ? t(item.simpleLabelKey) : t(item.labelKey)}
                aria-current={active === item.href ? 'page' : undefined}
                className={item.labelKey === 'settings' ? 'rail-item mt-auto' : 'rail-item'}
              >
                <NavIcon name={item.icon} />
                {t(labelKey)}
              </Link>
            );
          })}
          {mode === 'simple' && (
            <button
              type="button"
              aria-haspopup="dialog"
              aria-expanded={open}
              title={t('groupAdvanced')}
              className="rail-item mt-auto"
              data-selected={inDirectory || undefined}
              onClick={onOpen}
            >
              <NavIcon name="settings" />
              {t('groupAdvanced')}
            </button>
          )}
        </nav>
      </aside>
      {open && <Directory active={active} mode={mode} onClose={onClose} />}
    </>
  );
}
