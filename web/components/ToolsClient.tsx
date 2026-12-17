'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
  type BadgeTone,
} from '@/components/ui';
import {listTools} from '@/lib/api';
import {formatBytes, formatNumber, humanizeEnum, severityTone} from '@/lib/format';
import {errorMessage, prettyJSON} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {Tool} from '@/lib/types';

const RISK_KEYS: Record<string, string> = {
  low: 'riskLow',
  medium: 'riskMedium',
  high: 'riskHigh',
  critical: 'riskCritical',
};

const ROLE_KEYS: Record<string, string> = {
  supervisor: 'roleSupervisor',
  planner: 'rolePlanner',
  recon: 'roleRecon',
  analyst: 'roleAnalyst',
  exploit: 'roleExploit',
  verifier: 'roleVerifier',
  reporter: 'roleReporter',
  curator: 'roleCurator',
};

function riskTone(risk: string): BadgeTone {
  return severityTone(risk);
}

function ToolsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {Array.from({length: 4}).map((_, index) => (
          <Skeleton key={index} className="h-56" />
        ))}
      </div>
    </div>
  );
}

export default function ToolsClient() {
  const t = useTranslations('Tools');
  const tRoles = useTranslations('Runs');
  const locale = useLocale();
  const {token, ready} = useToken();
  const [tools, setTools] = useState<Tool[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setTools([]);
      setLoading(false);
      setLoaded(false);
      setError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const data = await listTools({signal});
        if (signal.aborted) return;
        setTools(data);
        setLoaded(true);
      } catch (err) {
        if (signal.aborted) return;
        if (typeof err === 'object' && err !== null && (err as {name?: unknown}).name === 'AbortError') {
          return;
        }
        setError(errorMessage(err));
        setLoaded(true);
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [ready, token, retryTick]);

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={loading}
          onClick={() => setRetryTick((value) => value + 1)}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6">
        {header}
        <ToolsSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <EmptyState title={t('tokenRequiredTitle')} description={t('tokenRequired')} />
      </div>
    );
  }

  const riskLabel = (risk: string) => {
    const key = RISK_KEYS[risk.trim().toLowerCase()];
    return key ? t(key) : humanizeEnum(risk);
  };
  const roleLabel = (role: string) => {
    const key = ROLE_KEYS[role.trim().toLowerCase()];
    return key ? tRoles(key) : humanizeEnum(role);
  };

  return (
    <div className="space-y-6">
      {header}

      {error ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : !loaded || (loading && tools.length === 0) ? (
        <ToolsSkeleton label={t('loading')} />
      ) : tools.length === 0 ? (
        <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />
      ) : (
        <>
          <p className="text-xs text-muted">{t('countLabel', {count: formatNumber(tools.length, locale)})}</p>
          <ul className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {tools.map((tool) => {
              const schema = prettyJSON(tool.input_schema);
              const risk = (tool.risk || '').toLowerCase();
              return (
                <li key={tool.name} className="h-full">
                  <Card className="flex h-full flex-col">
                    <CardHeader className="space-y-2">
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <CardTitle as="h3" className="break-all font-mono text-sm">
                          {tool.name}
                        </CardTitle>
                        <div className="flex flex-wrap gap-1.5">
                          <Badge tone={riskTone(risk)}>{riskLabel(tool.risk)}</Badge>
                          <Badge tone={tool.requires_approval ? 'warning' : 'neutral'}>
                            {tool.requires_approval ? t('approvalRequired') : t('approvalNotRequired')}
                          </Badge>
                        </div>
                      </div>
                      <p className="text-sm text-muted">{tool.description || t('noDescription')}</p>
                    </CardHeader>
                    <CardContent className="flex flex-1 flex-col gap-4">
                      <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                        <div>
                          <dt className="text-muted">{t('packLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">{tool.pack || '—'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('classLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">{tool.class || '—'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('networkLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">
                            {tool.network_mode || '—'}
                          </dd>
                        </div>
                        <div className="col-span-2">
                          <dt className="text-muted">{t('imageLabel')}</dt>
                          <dd className="mt-0.5 break-all font-mono text-text">
                            {tool.image || '—'}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('versionLabel')}</dt>
                          <dd className="mt-0.5 font-mono text-text">{tool.version || '—'}</dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('timeoutLabel')}</dt>
                          <dd className="mt-0.5 text-text">
                            {t('timeoutValue', {
                              seconds: formatNumber(tool.timeout_max_s, locale),
                            })}
                          </dd>
                        </div>
                        <div>
                          <dt className="text-muted">{t('outputLabel')}</dt>
                          <dd className="mt-0.5 text-text">
                            {formatBytes(tool.max_output_bytes, locale)}
                          </dd>
                        </div>
                      </dl>

                      <div className="space-y-1.5">
                        <div className="text-xs text-muted">{t('rolesLabel')}</div>
                        <div className="flex flex-wrap gap-1.5">
                          {tool.allowed_roles && tool.allowed_roles.length > 0 ? (
                            tool.allowed_roles.map((role) => (
                              <Badge key={role} tone="info">
                                {roleLabel(role)}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-muted">{t('noRoles')}</span>
                          )}
                        </div>
                      </div>

                      {schema ? (
                        <details className="mt-auto rounded-card border border-border bg-surface-2/60">
                          <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-muted hover:text-text">
                            {t('schemaLabel')}
                          </summary>
                          <pre className="max-h-56 overflow-auto border-t border-border p-3 font-mono text-xs text-text">
                            {schema}
                          </pre>
                        </details>
                      ) : null}
                    </CardContent>
                  </Card>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </div>
  );
}
