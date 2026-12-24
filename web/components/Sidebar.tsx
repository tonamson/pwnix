'use client';

import {useId, useRef, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {Input, Modal} from '@/components/ui';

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
}

export interface NavGroup {
  key: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    key: 'groupOverview',
    items: [{href: '/', labelKey: 'dashboard', icon: 'dashboard', exact: true}],
  },
  {
    key: 'groupOperations',
    items: [
      {href: '/engagements', labelKey: 'engagements', icon: 'engagements'},
      {href: '/campaigns', labelKey: 'campaigns', icon: 'campaigns'},
      {href: '/impact', labelKey: 'impact', icon: 'impact'},
      {href: '/runs', labelKey: 'runs', icon: 'runs'},
      {href: '/sessions', labelKey: 'sessionsC2', icon: 'sessions'},
      {href: '/cloud', labelKey: 'cloud', icon: 'cloud'},
      {href: '/playbooks', labelKey: 'playbooks', icon: 'playbooks'},
      {href: '/topology', labelKey: 'topology', icon: 'topology'},
      {href: '/vault', labelKey: 'vault', icon: 'vault'},
      {href: '/findings', labelKey: 'findings', icon: 'findings'},
      {href: '/research', labelKey: 'research', icon: 'research'},
      {href: '/approvals', labelKey: 'approvals', icon: 'approvals'},
      {href: '/policy', labelKey: 'policy', icon: 'policy'},
      {href: '/curator', labelKey: 'curator', icon: 'curator'},
      {href: '/crypto', labelKey: 'crypto', icon: 'crypto', matchPrefix: '/crypto'},
    ],
  },
  {
    key: 'groupResources',
    items: [
      {href: '/reports', labelKey: 'reports', icon: 'reports'},
      {href: '/stats', labelKey: 'stats', icon: 'stats'},
      {href: '/cve-library', labelKey: 'cveLibrary', icon: 'cveLibrary'},
      {href: '/logs', labelKey: 'logs', icon: 'logs'},
      {href: '/system', labelKey: 'system', icon: 'system'},
    ],
  },
  {
    key: 'groupSettings',
    items: [
      {href: '/providers', labelKey: 'providers', icon: 'providers'},
      {
        href: '/settings/general',
        labelKey: 'settings',
        icon: 'settings',
        matchPrefix: '/settings',
      },
      {
        href: '/settings/lab',
        labelKey: 'lab',
        icon: 'settings',
      },
      {
        href: '/settings/cloud',
        labelKey: 'cloud',
        icon: 'settings',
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
const SHORT_LABELS: Record<string, string> = {
  dashboard: 'overviewShort',
  engagements: 'engagementsShort',
};

function normalizeSearch(value: string) {
  return value.toLowerCase().normalize('NFD').replace(/\p{M}/gu, '').replaceAll('đ', 'd').trim();
}

function Directory({active, onClose}: {active: string; onClose: () => void}) {
  const t = useTranslations('Nav');
  const id = useId();
  const search = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState('');
  const filter = normalizeSearch(query);
  const groups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) =>
      normalizeSearch(`${t(item.labelKey)} ${t(group.key)} ${item.href}`).includes(filter),
    ),
  })).filter((group) => group.items.length);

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
        {!groups.length && <p role="status" className="py-4 text-muted">{t('noPages')}</p>}
        {groups.map((group) => {
          const headingId = `${id}-${group.key}`;
          return (
            <div key={group.key} role="group" aria-labelledby={headingId}>
              <span id={headingId} className="mb-1 block font-mono text-xs uppercase tracking-wider text-muted">
                {t(group.key)}
              </span>
              <div className="grid gap-1 sm:grid-cols-2">
                {group.items.map((item) => (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={onClose}
                    aria-current={active === item.href ? 'page' : undefined}
                    className="flex min-h-11 items-center gap-3 rounded-md px-3 hover:bg-surface-2 focus-visible:-outline-offset-2 aria-[current=page]:bg-primary/10 aria-[current=page]:text-primary"
                  >
                    <NavIcon name={item.icon} />
                    {t(item.labelKey)}
                  </Link>
                ))}
              </div>
            </div>
          );
        })}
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
  const active = activeNavHref(usePathname() ?? '/');
  const inDirectory = !RAIL_ITEMS.some((item) => item.href === active);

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
            className="rail-item mb-2 border border-border bg-surface-2"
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
          {RAIL_ITEMS.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              title={t(item.labelKey)}
              aria-current={active === item.href ? 'page' : undefined}
              className={item.labelKey === 'settings' ? 'rail-item mt-auto' : 'rail-item'}
            >
              <NavIcon name={item.icon} />
              {t(SHORT_LABELS[item.labelKey] ?? item.labelKey)}
            </Link>
          ))}
        </nav>
      </aside>
      {open && <Directory active={active} onClose={onClose} />}
    </>
  );
}
