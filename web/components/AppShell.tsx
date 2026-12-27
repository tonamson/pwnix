'use client';

import {useEffect, useState, type ReactNode} from 'react';
import {useTranslations} from 'next-intl';
import Sidebar from './Sidebar';
import Topbar from './Topbar';
import GlobalAssistant from './GlobalAssistant';

export default function AppShell({children}: {children: ReactNode}) {
  const t = useTranslations('Shell');
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    function openDirectory(event: KeyboardEvent) {
      if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== 'k') return;
      if (document.querySelector('[aria-modal="true"]')) return;
      event.preventDefault();
      setSidebarOpen(true);
    }
    document.addEventListener('keydown', openDirectory);
    return () => document.removeEventListener('keydown', openDirectory);
  }, []);

  return (
    <div className="pwnix-workspace flex min-h-dvh flex-col bg-bg text-text">
      <a
        href="#main-content"
        onClick={() => {
          window.setTimeout(() => document.getElementById('main-content')?.focus(), 0);
        }}
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[70] focus:rounded-none focus:bg-primary focus:px-4 focus:py-2 focus:text-sm focus:font-medium focus:text-primary-foreground focus:shadow-none"
      >
        {t('skipToContent')}
      </a>

      <Topbar menuOpen={sidebarOpen} onOpenMenu={() => setSidebarOpen(true)} />
      <Sidebar open={sidebarOpen} onOpen={() => setSidebarOpen(true)} onClose={() => setSidebarOpen(false)} />

      <div className="flex min-w-0 flex-1 flex-col lg:pl-[var(--rail-width)]">
        <main
          id="main-content"
          tabIndex={-1}
          className="w-full min-w-0 flex-1 px-4 py-6 focus-visible:outline-none sm:px-6 lg:px-8"
        >
          {children}
        </main>

        <footer className="border-t border-border px-4 py-5 pr-32 font-mono text-xs text-muted sm:pl-6 lg:pl-8">
          {t('footer')}
        </footer>
      </div>

      <GlobalAssistant />
    </div>
  );
}
