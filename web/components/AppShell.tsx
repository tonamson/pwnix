'use client';

import {useState, type ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import Sidebar from './Sidebar';
import Topbar from './Topbar';
import {TokenBanner, TokenModal} from './TokenGate';

export default function AppShell({children}: {children: ReactNode}) {
  const t = useTranslations('Shell');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [tokenOpen, setTokenOpen] = useState(false);

  return (
    <div className="min-h-screen bg-bg text-text">
      <a
        href="#main-content"
        onClick={() => {
          window.setTimeout(() => document.getElementById('main-content')?.focus(), 0);
        }}
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[70] focus:rounded-card focus:bg-primary focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground focus:shadow-lg"
      >
        {t('skipToContent')}
      </a>

      <Sidebar mobileOpen={sidebarOpen} onClose={() => setSidebarOpen(false)} />

      <div className="flex min-h-screen flex-col lg:pl-64">
        <Topbar
          menuOpen={sidebarOpen}
          onOpenMenu={() => setSidebarOpen(true)}
          onOpenToken={() => setTokenOpen(true)}
        />

        <main
          id="main-content"
          tabIndex={-1}
          className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 focus-visible:outline-none sm:px-6 lg:px-8"
        >
          <TokenBanner onOpenToken={() => setTokenOpen(true)} />
          {children}
        </main>

        <footer className="border-t border-border px-4 py-4 text-xs text-muted sm:px-6 lg:px-8">
          {t('footer')}
        </footer>
      </div>

      <TokenModal open={tokenOpen} onClose={() => setTokenOpen(false)} />
    </div>
  );
}
