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
  Select,
  Skeleton,
} from '@/components/ui';
import {API_BASE, getHealth, getTrainingCaptureSettings, updateTrainingCaptureSettings} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import type {Health, TraceCaptureMode, TrainingCaptureSettings} from '@/lib/types';

const TRACE_CAPTURE_MODES: TraceCaptureMode[] = ['off', 'metadata', 'full'];

type TrainingCaptureField = keyof TrainingCaptureSettings;

function TrainingCaptureCard() {
  const t = useTranslations('SettingsGeneral');
  const [settings, setSettings] = useState<TrainingCaptureSettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState<TrainingCaptureField | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    getTrainingCaptureSettings({signal: controller.signal})
      .then((result) => {
        if (!controller.signal.aborted) setSettings(result);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(errorMessage(err));
      });
    return () => controller.abort();
  }, []);

  async function change(field: TrainingCaptureField, value: TraceCaptureMode) {
    setSaving(field);
    setSaved(false);
    setError(null);
    try {
      setSettings(await updateTrainingCaptureSettings({[field]: value}));
      setSaved(true);
    } catch (err: unknown) {
      setError(errorMessage(err));
    } finally {
      setSaving(null);
    }
  }

  const fields: {field: TrainingCaptureField; label: string; hint: string}[] = [
    {
      field: 'default_trace_capture_mode',
      label: t('trainingDefaultLabel'),
      hint: t('trainingDefaultHint'),
    },
    {
      field: 'assistant_trace_capture_mode',
      label: t('trainingAssistantLabel'),
      hint: t('trainingAssistantHint'),
    },
  ];

  return (
    <Card>
      <CardHeader>
        <div className="space-y-1">
          <CardTitle as="h3">{t('trainingTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('trainingDescription')}</p>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {settings === null && error === null ? (
          <Skeleton className="h-10 w-full" />
        ) : null}
        {settings
          ? fields.map(({field, label, hint}) => (
              <div key={field} className="space-y-1">
                <label htmlFor={`training-${field}`} className="block text-sm font-medium text-text">
                  {label}
                </label>
                <Select
                  id={`training-${field}`}
                  value={settings[field]}
                  disabled={saving !== null}
                  aria-describedby={`training-${field}-hint`}
                  onChange={(event) => void change(field, event.target.value as TraceCaptureMode)}
                >
                  {TRACE_CAPTURE_MODES.map((mode) => (
                    <option key={mode} value={mode}>
                      {t(`traceMode_${mode}`)}
                    </option>
                  ))}
                </Select>
                <p id={`training-${field}-hint`} className="text-xs text-muted">
                  {hint}
                </p>
              </div>
            ))
          : null}
        <p className="text-xs text-muted">{t('trainingServerCeiling')}</p>
        {error ? (
          <p role="alert" className="break-words text-sm text-danger">
            {error}
          </p>
        ) : null}
        {saved ? (
          <p role="status" className="text-xs text-muted">
            {t('trainingSaved')}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

type HealthState =
  | {kind: 'loading'}
  | {kind: 'ok'; health: Health}
  | {kind: 'error'; message: string};

export default function GeneralClient() {
  const t = useTranslations('SettingsGeneral');
  const locale = useLocale();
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
            <CardTitle as="h3">{t('apiBaseTitle')}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <code className="block break-all rounded-card border border-border bg-surface-2 px-3 py-2 font-mono text-xs text-text">
              {API_BASE || t('apiBaseSameOrigin')}
            </code>
            <p className="text-xs text-muted">{t('apiBaseHint')}</p>
          </CardContent>
        </Card>

        <TrainingCaptureCard />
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
