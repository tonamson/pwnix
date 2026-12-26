'use client';

import {useEffect, useId, useMemo, useState, type FormEvent} from 'react';
import {useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {useUiMode} from '@/components/use-ui-mode';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Skeleton,
  useToast,
  type BadgeTone,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  getPlaybook,
  listEngagements,
  listPlaybooks,
  setPlaybookEnabled,
  startPlaybookRun,
} from '@/lib/api';
import {humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  Engagement,
  PlaybookDetail,
  PlaybookParam,
  PlaybookSummary,
  StartPlaybookRunResponse,
} from '@/lib/types';

const PROFILES = ['web', 'apt', 'cloud', 'research'] as const;

function playbookProfileLabel(t: (key: string) => string, profile: string): string {
  switch (profile) {
    case 'web':
      return t('profileWeb');
    case 'apt':
      return t('profileApt');
    case 'cloud':
      return t('profileCloud');
    case 'research':
      return t('profileResearch');
    default:
      return humanizeEnum(profile);
  }
}

function playbookTrustLabel(t: (key: string) => string, trust: string): string {
  switch (trust) {
    case 'untrusted':
      return t('trustUntrusted');
    case 'derived':
      return t('trustDerived');
    case 'verified':
      return t('trustVerified');
    default:
      return humanizeEnum(trust);
  }
}

function trustTone(trust: string): BadgeTone {
  if (trust === 'verified') return 'success';
  if (trust === 'derived') return 'info';
  if (trust === 'untrusted') return 'warning';
  return 'neutral';
}

function playbookEnvironmentLabel(t: (key: string) => string, environment: string): string {
  switch (environment) {
    case 'lab':
      return t('environmentLab');
    case 'production':
      return t('environmentProduction');
    case 'any':
      return t('environmentAny');
    default:
      return humanizeEnum(environment);
  }
}

function runStatusLabel(t: (key: string) => string, status: string): string {
  switch (status) {
    case 'pending':
      return t('runStatusPending');
    case 'running':
      return t('runStatusRunning');
    case 'completed':
      return t('runStatusCompleted');
    case 'failed':
      return t('runStatusFailed');
    case 'stopped':
      return t('runStatusStopped');
    default:
      return humanizeEnum(status);
  }
}

function ParameterField({
  param,
  value,
  onChange,
  disabled,
  idPrefix,
  labelRequired,
  labelOptional,
  placeholder,
  selectPlaceholder,
  credentialHint,
}: {
  param: PlaybookParam;
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
  idPrefix: string;
  labelRequired: string;
  labelOptional: string;
  placeholder: string;
  selectPlaceholder: string;
  credentialHint: string;
}) {
  const id = `${idPrefix}-${param.name}`;
  const label = `${param.name} — ${param.required ? labelRequired : labelOptional}`;
  const isCredential = param.type === 'credential_ref' || param.type === 'cloud_credential_ref';
  const options = Array.isArray(param.enum) ? param.enum : [];
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-xs font-medium text-text">
        {label}
      </label>
      {options.length > 0 ? (
        <Select
          id={id}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
        >
          <option value="">{selectPlaceholder}</option>
          {options.map((option) => (
            <option key={option} value={option}>
              {option}
            </option>
          ))}
        </Select>
      ) : (
        <Input
          id={id}
          value={value}
          disabled={disabled}
          autoComplete="off"
          spellCheck={false}
          inputMode={param.type === 'ip' ? 'decimal' : undefined}
          placeholder={placeholder}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
      {isCredential ? (
        <p className="text-xs text-muted">{credentialHint}</p>
      ) : null}
    </div>
  );
}

export default function PlaybooksClient() {
  const t = useTranslations('Playbooks');
  const [mode] = useUiMode();
  const {token, ready} = useToken();
  const {toast} = useToast();
  const prefix = useId();

  const [playbooks, setPlaybooks] = useState<PlaybookSummary[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [profile, setProfile] = useState<string>('all');
  const [enabled, setEnabled] = useState<string>('all');
  const [selectedId, setSelectedId] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [detailRetryTick, setDetailRetryTick] = useState(0);

  const [detail, setDetail] = useState<PlaybookDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [toggling, setToggling] = useState(false);

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementId, setEngagementId] = useState('');
  const [params, setParams] = useState<Record<string, string>>({});
  const [paramError, setParamError] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState('');
  const [started, setStarted] = useState<StartPlaybookRunResponse | null>(null);

  const activeEngagements = useMemo(
    () => engagements.filter((item) => item.status === 'active'),
    [engagements],
  );

  useEffect(() => {
    if (!ready || !token) {
      setPlaybooks([]);
      setLoading(false);
      setLoadError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setLoading(true);
    setLoadError('');
    const query: {profile?: string; enabled?: string} = {};
    if (profile !== 'all') query.profile = profile;
    if (enabled !== 'all') query.enabled = enabled;
    void listPlaybooks(query, {signal})
      .then((list) => {
        if (signal.aborted) return;
        setPlaybooks(list);
        setSelectedId((current) => {
          if (current && list.some((item) => item.id === current)) return current;
          return list[0]?.id ?? '';
        });
      })
      .catch((err) => {
        if (signal.aborted) return;
        setLoadError(errorMessage(err));
        setPlaybooks([]);
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, profile, enabled, retryTick]);

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    const {signal} = controller;
    void listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        setEngagements(list);
        setEngagementId((current) => {
          if (current) return current;
          return list.find((item) => item.status === 'active')?.id ?? '';
        });
      })
      .catch(() => {
        if (signal.aborted) return;
        setEngagements([]);
      });
    return () => controller.abort();
  }, [ready, token]);

  useEffect(() => {
    if (!ready || !token || !selectedId) {
      setDetail(null);
      setDetailError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setDetailLoading(true);
    setDetailError('');
    setStarted(null);
    setStartError('');
    void getPlaybook(selectedId, {signal})
      .then((data) => {
        if (signal.aborted) return;
        setDetail(data);
        setParams({});
      })
      .catch((err) => {
        if (signal.aborted) return;
        setDetail(null);
        setDetailError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) setDetailLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedId, detailRetryTick]);

  async function togglePlaybook() {
    if (!detail) return;
    setToggling(true);
    try {
      const updated = await setPlaybookEnabled(detail.id, !detail.enabled);
      setDetail((current) => (current ? {...current, enabled: updated.enabled} : current));
      setPlaybooks((current) =>
        current.map((item) => (item.id === updated.id ? {...item, enabled: updated.enabled} : item)),
      );
    } catch (err) {
      toast({tone: 'danger', title: t('toggleError'), description: errorMessage(err)});
    } finally {
      setToggling(false);
    }
  }

  async function submitRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!detail || starting) return;
    setStartError('');
    setStarted(null);
    const missing = detail.spec.params
      .filter((param) => param.required && !(params[param.name] ?? '').trim())
      .map((param) => param.name);
    if (missing.length > 0) {
      setParamError(`${t('required')}: ${missing.join(', ')}`);
      return;
    }
    if (!engagementId) {
      setParamError(t('noEngagements'));
      return;
    }
    setParamError('');
    setStarting(true);
    try {
      const result = await startPlaybookRun(engagementId, {
        playbook: detail.name,
        version: detail.version,
        params,
      });
      setStarted(result);
      toast({tone: 'success', title: t('runStarted')});
    } catch (err) {
      setStartError(errorMessage(err));
    } finally {
      setStarting(false);
    }
  }

  if (!ready) {
    return (
      <div className="space-y-4" aria-busy="true">
        <Skeleton className="h-24" />
        <Skeleton className="h-48" />
      </div>
    );
  }

  if (!token) {
    return <ApiUnavailable />;
  }

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h1 className="text-xl font-semibold text-text">{t('title')}</h1>
        <p className="max-w-3xl text-sm text-muted">{t('subtitle')}</p>
      </header>

      <Card>
        <CardContent className="flex flex-col gap-3 py-4 sm:flex-row sm:items-end">
          <div className="space-y-1.5">
            <label htmlFor={`${prefix}-profile`} className="text-xs font-medium text-muted">
              {t('profileFilter')}
            </label>
            <Select
              id={`${prefix}-profile`}
              value={profile}
              onChange={(event) => setProfile(event.target.value)}
            >
              <option value="all">{t('allProfiles')}</option>
              {PROFILES.map((value) => (
                <option key={value} value={value}>
                  {playbookProfileLabel(t, value)}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <label htmlFor={`${prefix}-enabled`} className="text-xs font-medium text-muted">
              {t('enabledFilter')}
            </label>
            <Select
              id={`${prefix}-enabled`}
              value={enabled}
              onChange={(event) => setEnabled(event.target.value)}
            >
              <option value="all">{t('allStates')}</option>
              <option value="true">{t('enabledOnly')}</option>
              <option value="false">{t('disabledOnly')}</option>
            </Select>
          </div>
        </CardContent>
      </Card>

      {loading ? (
        <div className="space-y-3" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-32" />
          <Skeleton className="h-32" />
        </div>
      ) : loadError ? (
        <ErrorState
          title={t('loadError')}
          message={loadError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : playbooks.length === 0 ? (
        <EmptyState title={t('emptyTitle')} description={t('emptyDescription')} />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[22rem_minmax(0,1fr)] lg:items-start">
          <ul className="space-y-2" aria-label={t('title')}>
            {playbooks.map((item) => {
              const active = item.id === selectedId;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(item.id)}
                    aria-pressed={active}
                    className={`w-full rounded-card border px-4 py-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                      active
                        ? 'border-primary/60 bg-primary/10'
                        : 'border-border bg-surface hover:bg-surface-2'
                    }`}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="break-all text-sm font-semibold text-text">{item.name}</span>
                      <Badge tone={item.enabled ? 'success' : 'neutral'}>
                        {item.enabled ? t('statusEnabled') : t('statusDisabled')}
                      </Badge>
                    </div>
                    <p className="mt-1 line-clamp-2 text-xs text-muted">{item.description}</p>
                    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-muted">
                      <span>{playbookProfileLabel(t, item.profile)}</span>
                      <span aria-hidden="true">·</span>
                      <span>{t('techniqueCount', {count: item.technique_count})}</span>
                      <span aria-hidden="true">·</span>
                      <span>{item.version}</span>
                      <Badge tone="neutral">{item.license || '—'}</Badge>
                      <Badge tone={trustTone(item.trust)}>
                        {t('trust')}: {playbookTrustLabel(t, item.trust)}
                      </Badge>
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>

          <div className="space-y-4">
            {detailLoading ? (
              <Skeleton className="h-72" />
            ) : detailError ? (
              <ErrorState
                title={t('loadError')}
                message={detailError}
                onRetry={() => setDetailRetryTick((value) => value + 1)}
                retryLabel={t('retry')}
              />
            ) : !detail ? (
              <EmptyState title={t('detailTitle')} description={t('selectPrompt')} />
            ) : (
              <>
                <Card>
                  <CardHeader className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <CardTitle className="break-all text-lg">{detail.name}</CardTitle>
                      <Badge tone={detail.enabled ? 'success' : 'neutral'}>
                        {detail.enabled ? t('statusEnabled') : t('statusDisabled')}
                      </Badge>
                      <Badge tone={trustTone(detail.trust)}>
                        {t('trust')}: {playbookTrustLabel(t, detail.trust)}
                      </Badge>
                    </div>
                    <p className="text-sm text-muted">{detail.description}</p>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
                      <div>
                        <dt className="text-xs uppercase tracking-wide text-muted">{t('profile')}</dt>
                        <dd className="text-text">{playbookProfileLabel(t, detail.profile)}</dd>
                      </div>
                      <div>
                        <dt className="text-xs uppercase tracking-wide text-muted">{t('version')}</dt>
                        <dd className="text-text">{detail.version}</dd>
                      </div>
                      <div>
                        <dt className="text-xs uppercase tracking-wide text-muted">{t('environment')}</dt>
                        <dd className="text-text">
                          {playbookEnvironmentLabel(t, detail.spec.environment)}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-xs uppercase tracking-wide text-muted">{t('license')}</dt>
                        <dd className="text-text">{detail.license || '—'}</dd>
                      </div>
                      <div>
                        <dt className="text-xs uppercase tracking-wide text-muted">
                          {t('runsCount', {count: detail.runs_count})}
                        </dt>
                        <dd className="text-text">{detail.runs_count}</dd>
                      </div>
                    </dl>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        loading={toggling}
                        onClick={() => {
                          void togglePlaybook();
                        }}
                      >
                        {detail.enabled ? t('disable') : t('enable')}
                      </Button>
                    </div>
                    {detail.license_note ? (
                      <p className="text-xs text-muted">{detail.license_note}</p>
                    ) : null}
                    {mode === 'advanced' ? (
                    <details className="rounded-card border border-border bg-surface-2/40 px-3 py-2">
                      <summary className="cursor-pointer text-sm font-medium text-text">
                        {t('advanced')}
                      </summary>
                      <div className="mt-3 space-y-3 text-sm">
                        <div>
                          <p className="text-xs font-medium uppercase tracking-wide text-muted">
                            {t('techniques')}
                          </p>
                          <ul className="mt-1 space-y-1">
                            {detail.spec.techniques.map((technique) => (
                              <li key={technique.id} className="text-text">
                                <span className="font-mono text-xs">{technique.id}</span>{' '}
                                {technique.name}
                              </li>
                            ))}
                          </ul>
                        </div>
                        {detail.spec.stop_conditions.length > 0 ? (
                          <div>
                            <p className="text-xs font-medium uppercase tracking-wide text-muted">
                              {t('stopConditions')}
                            </p>
                            <ul className="mt-1 list-disc space-y-1 pl-5 text-text">
                              {detail.spec.stop_conditions.map((item) => (
                                <li key={item}>{item}</li>
                              ))}
                            </ul>
                          </div>
                        ) : null}
                        {detail.spec.cleanup.length > 0 ? (
                          <div>
                            <p className="text-xs font-medium uppercase tracking-wide text-muted">
                              {t('cleanup')}
                            </p>
                            <ul className="mt-1 list-disc space-y-1 pl-5 text-text">
                              {detail.spec.cleanup.map((item) => (
                                <li key={item}>{item}</li>
                              ))}
                            </ul>
                          </div>
                        ) : null}
                      </div>
                    </details>
                    ) : null}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle className="text-base">{t('runTitle')}</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <form className="space-y-4" onSubmit={submitRun}>
                      <div className="space-y-1.5">
                        <label htmlFor={`${prefix}-engagement`} className="text-xs font-medium text-text">
                          {t('engagement')}
                        </label>
                        {activeEngagements.length > 0 ? (
                          <Select
                            id={`${prefix}-engagement`}
                            value={engagementId}
                            disabled={starting}
                            onChange={(event) => setEngagementId(event.target.value)}
                          >
                            <option value="">{t('selectEngagement')}</option>
                            {activeEngagements.map((engagement) => (
                              <option key={engagement.id} value={engagement.id}>
                                {engagement.name}
                              </option>
                            ))}
                          </Select>
                        ) : (
                          <div className="space-y-2 rounded-card border border-border bg-surface-2/40 px-3 py-3">
                            <p className="text-sm text-muted">{t('noEngagementsHint')}</p>
                            <Link
                              href="/engagements"
                              className="inline-flex h-8 items-center justify-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              {t('noEngagementsAction')}
                            </Link>
                          </div>
                        )}
                      </div>

                      {detail.spec.params.length === 0 ? (
                        <p className="text-sm text-muted">{t('noParameters')}</p>
                      ) : (
                        <div className="grid gap-3 sm:grid-cols-2">
                          {detail.spec.params.map((param) => (
                            <ParameterField
                              key={param.name}
                              param={param}
                              value={params[param.name] ?? ''}
                              onChange={(value) =>
                                setParams((current) => ({...current, [param.name]: value}))
                              }
                              disabled={starting}
                              idPrefix={prefix}
                              labelRequired={t('required')}
                              labelOptional={t('optional')}
                              placeholder={t('paramPlaceholder', {name: param.name})}
                              selectPlaceholder={t('selectOption')}
                              credentialHint={t('credentialRefHint')}
                            />
                          ))}
                        </div>
                      )}

                      <p className="text-xs text-muted">{t('credentialRefHint')}</p>
                      {paramError ? (
                        <p role="alert" className="text-sm text-danger">
                          {paramError}
                        </p>
                      ) : null}
                      {startError ? (
                        <p role="alert" className="text-sm text-danger">
                          {t('runError')} {startError}
                        </p>
                      ) : null}
                      {started ? (
                        <div className="flex flex-wrap items-center gap-3 rounded-card border border-success/40 bg-success/10 px-3 py-2 text-sm text-text">
                          <Badge tone={statusTone(started.status)}>
                            {runStatusLabel(t, started.status)}
                          </Badge>
                          <span className="font-mono text-xs break-all">{started.run_id}</span>
                          <Link
                            href={{pathname: '/runs', query: {id: started.run_id}}}
                            className="text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {t('openRun')}
                          </Link>
                        </div>
                      ) : null}
                      <Button
                        type="submit"
                        loading={starting}
                        disabled={!engagementId || detail.spec.params.some(
                          (param) => param.required && !(params[param.name] ?? '').trim(),
                        )}
                      >
                        {starting ? t('starting') : t('startRun')}
                      </Button>
                    </form>
                  </CardContent>
                </Card>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
