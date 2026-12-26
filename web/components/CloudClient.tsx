'use client';

import {useCallback, useEffect, useMemo, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link} from '@/i18n/navigation';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import CleanupPanel from '@/components/CleanupPanel';
import {
  listCloudCredentialsVault,
  listCloudResources,
  listEngagements,
  listRunsByEngagement,
  revokeCloudCredential,
} from '@/lib/api';
import {
  cleanupStatusKey,
  cloudResourceStatusKey,
  maskedSecretText,
  providerKey,
} from '@/lib/servicesCloudUi.mjs';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  CloudCredentialVaultView,
  CloudResource,
  Engagement,
  Run,
} from '@/lib/types';

const RESOURCE_STATUSES = ['discovered', 'created', 'deleted', 'orphaned'];
const PROVIDERS = ['aws', 'azure', 'gcp'];

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateQuery(updates: Record<string, string | null>) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  for (const [key, value] of Object.entries(updates)) {
    if (value === null || value === '') params.delete(key);
    else params.set(key, value);
  }
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

function CloudSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-20" />
      <Skeleton className="h-44" />
      <Skeleton className="h-36" />
    </div>
  );
}

export default function CloudClient() {
  const t = useTranslations('Cloud');
  const tCleanup = useTranslations('Cleanup');
  const locale = useLocale();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [resources, setResources] = useState<CloudResource[]>([]);
  const [resourcesLoading, setResourcesLoading] = useState(false);
  const [resourcesLoaded, setResourcesLoaded] = useState(false);
  const [resourcesError, setResourcesError] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [providerFilter, setProviderFilter] = useState('');
  const [selectedResourceId, setSelectedResourceId] = useState('');

  const [credentials, setCredentials] = useState<CloudCredentialVaultView[]>([]);
  const [credentialsLoading, setCredentialsLoading] = useState(false);
  const [credentialsLoaded, setCredentialsLoaded] = useState(false);
  const [credentialsError, setCredentialsError] = useState('');
  const [revokeTarget, setRevokeTarget] = useState<CloudCredentialVaultView | null>(null);
  const [revokePending, setRevokePending] = useState(false);

  const [runs, setRuns] = useState<Run[]>([]);
  const [runsLoaded, setRunsLoaded] = useState(false);
  const [runsError, setRunsError] = useState('');
  const [selectedRunId, setSelectedRunId] = useState('');

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    const sync = () => {
      const resource = queryParam('resource');
      const run = queryParam('run_id');
      setSelectedResourceId(resource);
      setSelectedRunId(run);
    };
    window.addEventListener('popstate', sync);
    sync();
    return () => window.removeEventListener('popstate', sync);
  }, []);

  useEffect(() => {
    if (!ready) return;
    if (!token) {
      setEngagements([]);
      setEngagementsLoaded(false);
      setEngagementsError('');
      setSelectedEngagementId('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsError('');
    void listEngagements({signal})
      .then((list) => {
        if (signal.aborted) return;
        setEngagements(list);
        setEngagementsLoaded(true);
        const fromQuery = queryParam('engagement_id');
        const next = list.some((item) => item.id === fromQuery) ? fromQuery : (list[0]?.id ?? '');
        setSelectedEngagementId(next);
        if (next) updateQuery({engagement_id: next});
      })
      .catch((err) => {
        if (signal.aborted) return;
        setEngagements([]);
        setEngagementsLoaded(true);
        setEngagementsError(errorMessage(err));
      });
    return () => controller.abort();
  }, [ready, token, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setResources([]);
      setResourcesLoading(false);
      setResourcesLoaded(false);
      setResourcesError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setResourcesLoading(true);
    setResourcesError('');
    void listCloudResources(
      selectedEngagementId,
      {
        status: statusFilter || undefined,
        provider: providerFilter || undefined,
      },
      {signal},
    )
      .then((list) => {
        if (signal.aborted) return;
        setResources(list);
        setSelectedResourceId((current) => {
          if (current && list.some((item) => item.id === current)) return current;
          if (current) updateQuery({resource: null});
          return '';
        });
      })
      .catch((err) => {
        if (signal.aborted) return;
        setResources([]);
        setResourcesError(errorMessage(err));
      })
      .finally(() => {
        if (!signal.aborted) {
          setResourcesLoaded(true);
          setResourcesLoading(false);
        }
      });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, statusFilter, providerFilter, reloadTick, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setCredentials([]);
      setCredentialsLoading(false);
      setCredentialsLoaded(false);
      setCredentialsError('');
      setRuns([]);
      setRunsLoaded(false);
      setRunsError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setCredentialsLoading(true);
    setCredentialsError('');
    setRunsError('');
    void Promise.allSettled([
      listCloudCredentialsVault(selectedEngagementId, {signal}),
      listRunsByEngagement(selectedEngagementId, {signal}),
    ]).then(([credResult, runResult]) => {
      if (signal.aborted) return;
      if (credResult.status === 'fulfilled') {
        setCredentials(credResult.value);
      } else {
        setCredentials([]);
        setCredentialsError(errorMessage(credResult.reason));
      }
      setCredentialsLoaded(true);
      setCredentialsLoading(false);
      if (runResult.status === 'fulfilled') {
        const list = runResult.value;
        setRuns(list);
        setRunsLoaded(true);
        const fromQuery = queryParam('run_id');
        const next = list.some((item) => item.id === fromQuery) ? fromQuery : (list[0]?.id ?? '');
        setSelectedRunId(next);
        if (next) updateQuery({run_id: next});
      } else {
        setRuns([]);
        setRunsLoaded(true);
        setRunsError(errorMessage(runResult.reason));
      }
    });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick, retryTick]);

  const selectedEngagement = useMemo(
    () => engagements.find((item) => item.id === selectedEngagementId) ?? null,
    [engagements, selectedEngagementId],
  );
  const selectedResource = useMemo(
    () => resources.find((item) => item.id === selectedResourceId) ?? null,
    [resources, selectedResourceId],
  );

  const resourceStatusText = useCallback(
    (status: string) => {
      const key = cloudResourceStatusKey(status);
      return key ? t(key) : humanizeEnum(status);
    },
    [t],
  );
  const providerText = useCallback(
    (provider: string) => {
      const key = providerKey(provider);
      return key ? t(key) : humanizeEnum(provider);
    },
    [t],
  );
  const cleanupText = useCallback(
    (status: string) => {
      if (!status) return '—';
      const key = cleanupStatusKey(status);
      return key ? tCleanup(key) : humanizeEnum(status);
    },
    [tCleanup],
  );
  const credentialStatusText = useCallback(
    (status: string) => {
      if (status === 'active') return t('credentialStatusActive');
      if (status === 'revoked' || status === 'expired') return t('credentialStatusRevoked');
      return humanizeEnum(status);
    },
    [t],
  );

  function selectEngagement(nextId: string) {
    if (nextId === selectedEngagementId) return;
    setSelectedEngagementId(nextId);
    setSelectedResourceId('');
    setResources([]);
    setResourcesLoaded(false);
    setResourcesError('');
    setCredentials([]);
    setCredentialsLoaded(false);
    setCredentialsError('');
    setRuns([]);
    setRunsLoaded(false);
    setRunsError('');
    setSelectedRunId('');
    updateQuery({engagement_id: nextId || null, resource: null, run_id: null});
  }

  function selectResource(resourceId: string) {
    setSelectedResourceId(resourceId);
    updateQuery({resource: resourceId || null});
  }

  function selectRun(runId: string) {
    setSelectedRunId(runId);
    updateQuery({run_id: runId || null});
  }

  async function confirmRevokeCredential() {
    const target = revokeTarget;
    if (!target || !selectedEngagementId) return;
    setRevokePending(true);
    try {
      await revokeCloudCredential(selectedEngagementId, target.id);
      setRevokeTarget(null);
      toast({title: t('credentialRevoked'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      toast({
        title: t('credentialRevokeError'),
        description: errorMessage(err),
        tone: 'danger',
      });
    } finally {
      setRevokePending(false);
    }
  }

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">{t('title')}</h1>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </div>
      {ready && token ? (
        <Button
          variant="secondary"
          size="sm"
          loading={resourcesLoading || credentialsLoading}
          onClick={() => {
            setRetryTick((value) => value + 1);
            setReloadTick((value) => value + 1);
          }}
        >
          {t('refresh')}
        </Button>
      ) : null}
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" data-testid="cloud-page">
        {header}
        <CloudSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="cloud-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (engagementsError) {
    return (
      <div className="space-y-6" data-testid="cloud-page">
        {header}
        <ErrorState
          title={t('loadErrorTitle')}
          message={engagementsError}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      </div>
    );
  }

  if (!engagementsLoaded) {
    return (
      <div className="space-y-6" data-testid="cloud-page">
        {header}
        <CloudSkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6" data-testid="cloud-page">
        {header}
        <EmptyState
          title={t('noEngagements')}
          description={t('noEngagementsHint')}
          action={
            <Link
              href="/engagements"
              className="inline-flex h-8 items-center justify-center rounded-card border border-border bg-surface-2 px-3 text-xs font-medium text-text hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              {t('goToEngagements')}
            </Link>
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="cloud-page">
      {header}

      <Card>
        <CardHeader>
          <CardTitle>{t('engagementTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('engagementHint')}</p>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="max-w-md space-y-1">
            <label htmlFor="cloud-page-engagement" className="block text-xs font-medium text-muted">
              {t('selectEngagement')}
            </label>
            <Select
              id="cloud-page-engagement"
              value={selectedEngagementId}
              onChange={(event) => selectEngagement(event.target.value)}
            >
              {engagements.map((engagement) => (
                <option key={engagement.id} value={engagement.id}>
                  {engagement.name}
                </option>
              ))}
            </Select>
          </div>
          {selectedEngagement ? (
            <p className="text-xs text-muted">{selectedEngagement.name}</p>
          ) : null}
        </CardContent>
      </Card>

      {!selectedEngagement ? (
        <EmptyState title={t('noEngagementSelected')} />
      ) : (
        <>
          <Card>
            <CardHeader>
              <CardTitle>{t('resourcesTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('resourcesHint')}</p>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="cloud-resource-status" className="block text-xs font-medium text-muted">
                    {t('filterStatus')}
                  </label>
                  <Select
                    id="cloud-resource-status"
                    value={statusFilter}
                    onChange={(event) => setStatusFilter(event.target.value)}
                  >
                    <option value="">{t('allStatuses')}</option>
                    {RESOURCE_STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {resourceStatusText(status)}
                      </option>
                    ))}
                  </Select>
                </div>
                <div className="space-y-1">
                  <label htmlFor="cloud-resource-provider" className="block text-xs font-medium text-muted">
                    {t('filterProvider')}
                  </label>
                  <Select
                    id="cloud-resource-provider"
                    value={providerFilter}
                    onChange={(event) => setProviderFilter(event.target.value)}
                  >
                    <option value="">{t('allProviders')}</option>
                    {PROVIDERS.map((provider) => (
                      <option key={provider} value={provider}>
                        {providerText(provider)}
                      </option>
                    ))}
                  </Select>
                </div>
              </div>
              {resourcesError ? (
                <ErrorState
                  title={t('resourcesLoadError')}
                  message={resourcesError}
                  onRetry={() => setReloadTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : resourcesLoading && !resourcesLoaded ? (
                <Skeleton className="h-32" />
              ) : resources.length === 0 ? (
                <EmptyState title={t('resourcesEmpty')} description={t('resourcesEmptyHint')} />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('provider')}</TableHead>
                        <TableHead>{t('account')}</TableHead>
                        <TableHead>{t('region')}</TableHead>
                        <TableHead>{t('resource')}</TableHead>
                        <TableHead>{t('status')}</TableHead>
                        <TableHead>{t('tags')}</TableHead>
                        <TableHead>{t('cleanupStatus')}</TableHead>
                        <TableHead>{t('resourceDetails')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {resources.map((resource) => {
                        const tags = Object.entries(resource.tags ?? {})
                          .map(([key, value]) => `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}`)
                          .join(', ');
                        return (
                          <TableRow key={resource.id}>
                            <TableCell>{providerText(resource.provider)}</TableCell>
                            <TableCell className="font-mono text-xs">{resource.account || '—'}</TableCell>
                            <TableCell className="text-xs">{resource.region || '—'}</TableCell>
                            <TableCell className="break-all text-xs">
                              <span className="font-medium text-text">{resource.name || resource.resource_id}</span>
                              <span className="block font-mono text-[11px] text-muted">
                                {resource.resource_id}
                              </span>
                            </TableCell>
                            <TableCell>
                              <Badge tone={statusTone(resource.status)}>
                                {resourceStatusText(resource.status)}
                              </Badge>
                            </TableCell>
                            <TableCell className="max-w-xs break-words text-xs text-muted">
                              {tags || t('noTags')}
                            </TableCell>
                            <TableCell className="text-xs">
                              <span>{cleanupText(resource.cleanup_action_status)}</span>
                              {resource.cleanup_action_id ? (
                                <span className="block break-all font-mono text-[11px] text-muted">
                                  {resource.cleanup_action_id}
                                </span>
                              ) : null}
                            </TableCell>
                            <TableCell>
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                aria-pressed={resource.id === selectedResourceId}
                                onClick={() => selectResource(resource.id)}
                              >
                                {t('selectResource')}
                              </Button>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>

          {selectedResource ? (
            <Card>
              <CardHeader>
                <CardTitle>{t('resourceDetails')}</CardTitle>
              </CardHeader>
              <CardContent>
                <dl className="grid gap-3 text-xs sm:grid-cols-2">
                  <div>
                    <dt className="text-muted">{t('resource')}</dt>
                    <dd className="break-all font-mono text-text">{selectedResource.resource_id}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('kind')}</dt>
                    <dd className="break-all text-text">{selectedResource.kind || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('provider')}</dt>
                    <dd className="text-text">{providerText(selectedResource.provider)}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('account')}</dt>
                    <dd className="break-all font-mono text-text">{selectedResource.account || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('region')}</dt>
                    <dd className="text-text">{selectedResource.region || '—'}</dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('status')}</dt>
                    <dd>
                      <Badge tone={statusTone(selectedResource.status)}>
                        {resourceStatusText(selectedResource.status)}
                      </Badge>
                    </dd>
                  </div>
                  <div className="sm:col-span-2">
                    <dt className="text-muted">{t('tags')}</dt>
                    <dd className="break-words font-mono text-text">
                      {Object.keys(selectedResource.tags ?? {}).length > 0
                        ? Object.entries(selectedResource.tags).map(([key, value]) => (
                            <span key={key} className="mr-3 break-all">
                              {key}={typeof value === 'string' ? value : JSON.stringify(value)}
                            </span>
                          ))
                        : t('noTags')}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('cleanupActionId')}</dt>
                    <dd className="break-all font-mono text-text">
                      {selectedResource.cleanup_action_id || '—'}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-muted">{t('cleanupStatus')}</dt>
                    <dd className="text-text">{cleanupText(selectedResource.cleanup_action_status)}</dd>
                  </div>
                </dl>
              </CardContent>
            </Card>
          ) : null}

          <Card>
            <CardHeader>
              <CardTitle>{t('credentialsTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('credentialsHint')}</p>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <Link
                  href={{pathname: '/settings/cloud'}}
                  className="text-xs font-medium text-primary hover:underline"
                >
                  {t('createCredential')}
                </Link>
                <Link
                  href={{pathname: '/vault', query: {engagement_id: selectedEngagementId}}}
                  className="text-xs font-medium text-primary hover:underline"
                >
                  {t('openVault')}
                </Link>
              </div>
              {credentialsError ? (
                <ErrorState
                  title={t('credentialsLoadError')}
                  message={credentialsError}
                  onRetry={() => setReloadTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : credentialsLoading && !credentialsLoaded ? (
                <Skeleton className="h-24" />
              ) : credentials.length === 0 ? (
                <EmptyState
                  title={t('credentialsEmpty')}
                  description={t('credentialsEmptyHint')}
                />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('credentialRef')}</TableHead>
                        <TableHead>{t('label')}</TableHead>
                        <TableHead>{t('type')}</TableHead>
                        <TableHead>{t('secretMasked')}</TableHead>
                        <TableHead>{t('status')}</TableHead>
                        <TableHead>{t('createdAt')}</TableHead>
                        <TableHead>{t('revokeCredential')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {credentials.map((credential) => (
                        <TableRow key={credential.id}>
                          <TableCell className="break-all font-mono text-[11px]">
                            {credential.credential_ref || credential.id}
                          </TableCell>
                          <TableCell className="break-all text-xs">
                            {credential.principal || credential.target || '—'}
                          </TableCell>
                          <TableCell className="text-xs">
                            {credential.kind ? humanizeEnum(credential.kind) : '—'}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {maskedSecretText(credential)}
                          </TableCell>
                          <TableCell>
                            <Badge tone={statusTone(credential.status)}>
                              {credentialStatusText(credential.status)}
                            </Badge>
                          </TableCell>
                          <TableCell className="text-xs text-muted">
                            {formatDateTimeLocal(credential.created_at, locale)}
                          </TableCell>
                          <TableCell>
                            <Button
                              type="button"
                              variant="danger"
                              size="sm"
                              disabled={credential.status !== 'active'}
                              onClick={() => setRevokeTarget(credential)}
                            >
                              {t('revokeCredential')}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t('cleanupTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('cleanupHint')}</p>
            </CardHeader>
            <CardContent className="space-y-4">
              {runsError ? (
                <ErrorState
                  title={t('runsLoadError')}
                  message={runsError}
                  onRetry={() => setReloadTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : !runsLoaded ? (
                <Skeleton className="h-10" />
              ) : runs.length === 0 ? (
                <EmptyState title={t('noRuns')} />
              ) : (
                <>
                  <div className="max-w-md space-y-1">
                    <label htmlFor="cloud-cleanup-run" className="block text-xs font-medium text-muted">
                      {t('selectRun')}
                    </label>
                    <Select
                      id="cloud-cleanup-run"
                      value={selectedRunId}
                      onChange={(event) => selectRun(event.target.value)}
                    >
                      {runs.map((run) => (
                        <option key={run.id} value={run.id}>
                          {run.goal || run.id}
                        </option>
                      ))}
                    </Select>
                  </div>
                  {selectedRunId ? (
                    <CleanupPanel runId={selectedRunId} />
                  ) : (
                    <EmptyState title={t('noRunSelected')} />
                  )}
                </>
              )}
            </CardContent>
          </Card>
        </>
      )}

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title={t('revokeConfirmTitle')}
        description={t('revokeConfirmDescription', {
          ref: revokeTarget?.credential_ref || revokeTarget?.id || '',
        })}
        confirmLabel={t('revokeCredential')}
        loading={revokePending}
        onConfirm={() => void confirmRevokeCredential()}
        onCancel={() => {
          if (!revokePending) setRevokeTarget(null);
        }}
      />
    </div>
  );
}
