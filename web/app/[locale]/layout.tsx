import type {Metadata} from 'next';
import type {ReactNode} from 'react';
import {NextIntlClientProvider, hasLocale} from 'next-intl';
import {getMessages, setRequestLocale} from 'next-intl/server';
import {notFound} from 'next/navigation';
import {routing} from '@/i18n/routing';
import {ToastProvider} from '@/components/ui';
import AppShell from '@/components/AppShell';
import LocaleSync from '@/components/LocaleSync';
import '@fontsource/be-vietnam-pro/400.css';
import '@fontsource/be-vietnam-pro/500.css';
import '@fontsource/be-vietnam-pro/600.css';
import '@fontsource/ibm-plex-mono/500.css';
import '@fontsource-variable/space-grotesk';
import '../globals.css';

export const metadata: Metadata = {
  title: 'Pwnix',
  applicationName: 'Pwnix',
  description: 'AI agent harness for bug bounty teams with an authorized zero-day research workspace.',
};

export function generateStaticParams() {
  return routing.locales.map((locale) => ({locale}));
}

export default async function LocaleLayout({children, params}: {children: ReactNode; params: Promise<{locale: string}>}) {
  const {locale} = await params;
  if (!hasLocale(routing.locales, locale)) {
    notFound();
  }
  setRequestLocale(locale);
  const messages = await getMessages();
  return (
    <html lang={locale} data-theme="dark" suppressHydrationWarning>
      <head>
        {/* Static constant pre-hydration script (public/theme-init.js) applies
            the persisted theme before first paint; no user-supplied HTML. */}
        <script src="/theme-init.js" />
      </head>
      <body className="min-h-screen bg-bg text-text antialiased">
        <NextIntlClientProvider messages={messages}>
          <LocaleSync />
          <ToastProvider>
            <AppShell>{children}</AppShell>
          </ToastProvider>
        </NextIntlClientProvider>
      </body>
    </html>
  );
}
