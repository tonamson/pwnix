'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Skeleton,
} from '@/components/ui';
import {API_BASE, getHealth} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Health} from '@/lib/types';

type HealthState =
  | {kind: 'loading'}
  | {kind: 'ok'; health: Health}
  | {kind: 'error'; message: string};

export default function GeneralClient() {
  const t = useTranslations('SettingsGeneral');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [health, setHealth] = useState<HealthState>({kind: 'loading'});
  const [healthTick, setHealthTick] = useState(0);
  const [checkedAt, setCheckedAt] = useState<Date | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    const {signal} = controller;
    setHealth({kind: 'loading'});
    getHealth({signal})
      .then((result) => {
        if (signal.aborted) return;
        setHealth({kind: 'ok', health: result});
        setCheckedAt(new Date());
      })
      .catch((err: unknown) => {
        if (signal.aborted) return;
        if (typeof err === 'object' && err !== null && (err as {name?: unknown}).name === 'AbortError') {
          return;
        }
        setHealth({kind: 'error', message: errorMessage(err)});
        setCheckedAt(new Date());
      });
    return () => controller.abort();
  }, [healthTick]);

  const healthStatus = health.kind === 'ok' ? (health.health.status ?? '').trim() : '';
  const healthTone = statusTone(healthStatus);
  function healthStatusLabel(status: string): string {
    const normalized = status.toLowerCase();
    if (['ok', 'healthy', 'up'].includes(normalized)) return t('healthHealthy');
    if (normalized === 'degraded') return t('healthDegraded');
    if (['unhealthy', 'down', 'error', 'offline'].includes(normalized)) return t('healthUnhealthy');
    return status ? humanizeEnum(status) : t('healthUnknown');
  }
  const healthLabel =
    health.kind === 'ok'
      ? healthStatusLabel(healthStatus)
      : health.kind === 'error'
        ? t('healthError')
        : t('loading');

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </header>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <CardTitle as="h3">{t('healthTitle')}</CardTitle>
                <p className="text-xs text-muted">{t('healthDescription')}</p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setHealthTick((value) => value + 1)}
                loading={health.kind === 'loading'}
              >
                {t('refresh')}
              </Button>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {health.kind === 'loading' ? (
              <div className="space-y-2" aria-busy="true">
                <Skeleton className="h-6 w-28" />
                <p role="status" className="sr-only">
                  {t('loading')}
                </p>
              </div>
            ) : (
              <div aria-live="polite" className="flex flex-wrap items-center gap-2">
                <Badge tone={health.kind === 'error' ? 'danger' : healthTone}>{healthLabel}</Badge>
              </div>
            )}
            {health.kind === 'error' ? (
              <p role="alert" className="break-words text-sm text-danger">
                {health.message}
              </p>
            ) : null}
            {checkedAt ? (
              <p className="text-xs text-muted">
                {t('checkedAt', {time: formatDateTimeLocal(checkedAt, locale)})}
              </p>
            ) : null}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('tokenTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('tokenDescription')}</p>
          </CardHeader>
          <CardContent className="space-y-3">
            {!ready ? (
              <Skeleton className="h-6 w-28" />
            ) : (
              <Badge tone={token ? 'success' : 'warning'}>
                {token ? t('tokenStatusSet') : t('tokenStatusMissing')}
              </Badge>
            )}
            <p className="text-sm text-text">
              {ready && !token ? t('tokenMissing') : t('tokenGuidance')}
            </p>
            <ul className="space-y-1 text-xs text-muted">
              <li>
                {t('tokenFilePrefix')}{' '}
                <code className="rounded bg-surface-2 px-1 py-0.5 font-mono text-text">
                  /data/auth.token
                </code>
              </li>
              <li>
                {t('tokenCommandPrefix')}{' '}
                <code className="rounded bg-surface-2 px-1 py-0.5 font-mono text-text">
                  ./scripts/rt-docker.sh token
                </code>
              </li>
            </ul>
            <p className="text-xs text-muted">{t('tokenNeverShown')}</p>
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle as="h3">{t('apiBaseTitle')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <code className="block break-all rounded-card border border-border bg-surface-2 px-3 py-2 font-mono text-xs text-text">
              {API_BASE || t('apiBaseSameOrigin')}
            </code>
            <p className="text-xs text-muted">{t('apiBaseHint')}</p>
          </CardContent>
        </Card>
      </div>

      <section aria-labelledby="settings-general-quick-links" className="space-y-3">
        <h3 id="settings-general-quick-links" className="text-base font-semibold text-text">
          {t('quickLinksTitle')}
        </h3>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {[
            {
              href: '/settings/rate-limits',
              title: t('linkRateLimits'),
              description: t('linkRateLimitsDesc'),
            },
            {
              href: '/settings/tools',
              title: t('linkTools'),
              description: t('linkToolsDesc'),
            },
            {
              href: '/logs',
              title: t('linkLogs'),
              description: t('linkLogsDesc'),
            },
            {
              href: '/providers',
              title: t('linkProviders'),
              description: t('linkProvidersDesc'),
            },
            {
              href: '/engagements',
              title: t('linkEngagements'),
              description: t('linkEngagementsDesc'),
            },
            {
              href: '/stats',
              title: t('linkStats'),
              description: t('linkStatsDesc'),
            },
          ].map((link) => (
            <Link
              key={link.href}
              href={link.href}
              className="rounded-card border border-border bg-surface p-4 shadow-sm transition-colors hover:border-primary/50 hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-bg"
            >
              <div className="text-sm font-semibold text-text">{link.title}</div>
              <p className="mt-1 text-xs text-muted">{link.description}</p>
            </Link>
          ))}
        </div>
      </section>
    </div>
  );
}
