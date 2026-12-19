'use client';

import {useEffect, useId, useRef} from 'react';
import {useTranslations} from 'next-intl';
import {Link, usePathname} from '@/i18n/navigation';
import {cn} from '@/lib/cn';

export type NavIconName =
  | 'dashboard'
  | 'engagements'
  | 'runs'
  | 'playbooks'
  | 'topology'
  | 'vault'
  | 'findings'
  | 'approvals'
  | 'policy'
  | 'reports'
  | 'stats'
  | 'logs'
  | 'cveLibrary'
  | 'curator'
  | 'providers'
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
      {href: '/runs', labelKey: 'runs', icon: 'runs'},
      {href: '/playbooks', labelKey: 'playbooks', icon: 'playbooks'},
      {href: '/topology', labelKey: 'topology', icon: 'topology'},
      {href: '/vault', labelKey: 'vault', icon: 'vault'},
      {href: '/findings', labelKey: 'findings', icon: 'findings'},
      {href: '/approvals', labelKey: 'approvals', icon: 'approvals'},
      {href: '/policy', labelKey: 'policy', icon: 'policy'},
      {href: '/curator', labelKey: 'curator', icon: 'curator'},
    ],
  },
  {
    key: 'groupResources',
    items: [
      {href: '/reports', labelKey: 'reports', icon: 'reports'},
      {href: '/stats', labelKey: 'stats', icon: 'stats'},
      {href: '/cve-library', labelKey: 'cveLibrary', icon: 'cveLibrary'},
      {href: '/logs', labelKey: 'logs', icon: 'logs'},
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
  for (const group of NAV_GROUPS) {
    for (const item of group.items) {
      if (isNavItemActive(pathname, item)) return {group, item};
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
    case 'providers':
      return (
        <svg {...common}>
          <rect x="3" y="4" width="18" height="6" rx="2" />
          <rect x="3" y="14" width="18" height="6" rx="2" />
          <path d="M7 7h.01M7 17h.01M11 7h6M11 17h6" />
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

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

function SidebarNav({
  pathname,
  onNavigate,
  idPrefix,
}: {
  pathname: string;
  onNavigate?: () => void;
  idPrefix: string;
}) {
  const t = useTranslations('Nav');
  const activeHref = activeNavHref(pathname);
  return (
    <nav aria-label={t('navigation')} className="flex-1 overflow-y-auto px-3 py-4">
      <div className="space-y-6">
        {NAV_GROUPS.map((group) => {
          const headingId = `${idPrefix}-${group.key}`;
          return (
            <div key={group.key} role="group" aria-labelledby={headingId}>
              <span
                id={headingId}
                className="mb-2 block px-3 text-[0.6875rem] font-semibold uppercase tracking-wider text-muted"
              >
                {t(group.key)}
              </span>
              <ul className="space-y-1">
                {group.items.map((item) => {
                  const active = isNavItemActive(pathname, item) && item.href === activeHref;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        onClick={onNavigate}
                        aria-current={active ? 'page' : undefined}
                        className={cn(
                          'flex items-center gap-3 rounded-card px-3 py-2 text-sm font-medium transition-colors',
                          'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                          active
                            ? 'bg-primary/15 text-primary'
                            : 'text-muted hover:bg-surface-2 hover:text-text',
                        )}
                      >
                        <NavIcon name={item.icon} />
                        <span className="truncate">{t(item.labelKey)}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </div>
    </nav>
  );
}

function Brand({onNavigate}: {onNavigate?: () => void}) {
  const t = useTranslations('Shell');
  return (
    <Link
      href="/"
      onClick={onNavigate}
      className="flex items-center gap-3 rounded-card px-1 py-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <span
        aria-hidden="true"
        className="flex h-9 w-9 shrink-0 items-center justify-center rounded-card bg-primary text-sm font-bold text-primary-foreground"
      >
        RT
      </span>
      <span className="text-sm font-semibold tracking-tight text-text">{t('appName')}</span>
    </Link>
  );
}

export default function Sidebar({
  mobileOpen,
  onClose,
}: {
  mobileOpen: boolean;
  onClose: () => void;
}) {
  const tNav = useTranslations('Nav');
  const tShell = useTranslations('Shell');
  const pathname = usePathname() ?? '/';
  const idPrefix = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!mobileOpen) return;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const panel = panelRef.current;
    const firstFocusable = panel?.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
    firstFocusable?.focus();

    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        event.preventDefault();
        onCloseRef.current();
        return;
      }
      if (event.key !== 'Tab' || !panelRef.current) return;
      const focusable = Array.from(
        panelRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      ).filter((el) => el.getClientRects().length > 0 || el === document.activeElement);
      if (focusable.length === 0) {
        event.preventDefault();
        panelRef.current.focus();
        return;
      }
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener('keydown', handleKeyDown, true);
    return () => {
      document.removeEventListener('keydown', handleKeyDown, true);
      document.body.style.overflow = previousOverflow;
      if (previouslyFocused && typeof previouslyFocused.focus === 'function') {
        previouslyFocused.focus();
      }
    };
  }, [mobileOpen]);

  useEffect(() => {
    if (!mobileOpen) return;
    let mq: MediaQueryList;
    try {
      mq = window.matchMedia('(min-width: 1024px)');
    } catch {
      return;
    }
    const onChange = (event: MediaQueryListEvent) => {
      if (event.matches) onCloseRef.current();
    };
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, [mobileOpen]);

  return (
    <>
      <aside
        id="app-sidebar-desktop"
        className="fixed inset-y-0 left-0 z-40 hidden w-64 flex-col border-r border-border bg-surface lg:flex"
      >
        <div className="flex h-16 items-center border-b border-border px-4">
          <Brand />
        </div>
        <SidebarNav pathname={pathname} idPrefix={`${idPrefix}-desktop`} />
        <div className="border-t border-border px-4 py-3 text-xs text-muted">
          {tShell('footer')}
        </div>
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="absolute inset-0"
            style={{backgroundColor: 'var(--overlay)'}}
            aria-hidden="true"
            onClick={onClose}
          />
          <div
            id="app-sidebar-mobile"
            ref={panelRef}
            role="dialog"
            aria-modal="true"
            aria-label={tNav('navigation')}
            tabIndex={-1}
            className="absolute inset-y-0 left-0 flex w-72 max-w-[85vw] flex-col border-r border-border bg-surface shadow-xl focus-visible:outline-none"
          >
            <div className="flex h-16 items-center justify-between border-b border-border px-4">
              <Brand onNavigate={onClose} />
              <button
                type="button"
                onClick={onClose}
                aria-label={tNav('closeMenu')}
                className="inline-flex h-9 w-9 items-center justify-center rounded-card text-muted transition-colors hover:bg-surface-2 hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <svg
                  className="h-5 w-5"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth={2}
                  strokeLinecap="round"
                  aria-hidden="true"
                >
                  <path d="M6 6l12 12M18 6L6 18" />
                </svg>
              </button>
            </div>
            <SidebarNav pathname={pathname} onNavigate={onClose} idPrefix={`${idPrefix}-mobile`} />
            <div className="border-t border-border px-4 py-3 text-xs text-muted">
              {tShell('footer')}
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
