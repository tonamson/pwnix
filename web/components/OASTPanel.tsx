'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
import {useTranslations} from 'next-intl';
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {
  CapNotice,
  JobNotice,
  LoadingBlock,
  StepUpNotice,
  StatusBadge,
  ToolUnavailableNotice,
  useResearchStepUp,
  type ResearchApprovalCredentials,
} from '@/components/ResearchShared';
import {
  ApiError,
  createResearchOastSession,
  listResearchOastInteractions,
  listResearchOastSessions,
  pollResearchOastSession,
  stopResearchOastSession,
} from '@/lib/api';
import {formatDateTimeLocal} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  OastResearchInteraction,
  OastResearchSession,
} from '@/lib/types';

function errCode(err: unknown): string {
  return err instanceof ApiError ? err.code : '';
}

export default function OASTPanel({
  engagementId,
  runId,
}: {
  engagementId: string;
  runId: string;
}) {
  const t = useTranslations('Research');
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [sessions, setSessions] = useState<OastResearchSession[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const step = useResearchStepUp();
  const [pendingStepAction, setPendingStepAction] = useState<'create' | ''>('');
  const [capError, setCapError] = useState<unknown>(null);
  const [toolError, setToolError] = useState('');
  const [job, setJob] = useState<{label: string; id: string} | null>(null);
  const [busy, setBusy] = useState('');
  const [ttl, setTtl] = useState('15');
  const [notice, setNotice] = useState('');
  const [selectedId, setSelectedId] = useState('');
  const [interactions, setInteractions] = useState<OastResearchInteraction[]>([]);
  const [interactionsLoading, setInteractionsLoading] = useState(false);
  const [interactionsError, setInteractionsError] = useState('');

  const loadSessions = useCallback(
    async (signal?: AbortSignal) => {
      if (!token || !engagementId) return;
      setLoading(true);
      try {
        const list = await listResearchOastSessions({engagement_id: engagementId}, {signal});
        if (signal?.aborted) return;
        setSessions(Array.isArray(list) ? list : []);
        setError('');
      } catch (err) {
        if (signal?.aborted) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    void loadSessions(controller.signal);
    return () => controller.abort();
  }, [ready, token, loadSessions]);

  function clearStepUp() {
    step.clear();
    setPendingStepAction('');
  }

  function handleErr(err: unknown, action?: 'create'): string {
    setCapError(null);
    setToolError('');
    if (step.capture(err)) {
      if (action) setPendingStepAction(action);
      return '';
    }
    setPendingStepAction('');
    const code = errCode(err);
    if (code === 'cap_reached') {
      setCapError(err);
      return '';
    }
    if (code === 'tool_unavailable') {
      setToolError(errorMessage(err));
      return '';
    }
    return errorMessage(err);
  }

  async function createSession(
    event?: FormEvent<HTMLFormElement>,
    credentials: ResearchApprovalCredentials = step.credentials,
  ) {
    event?.preventDefault();
    setNotice('');
    setError('');
    step.clearError();
    setCapError(null);
    setToolError('');
    if (!engagementId) return;
    const parsedTtl = Number(ttl);
    setBusy('create');
    try {
      const res = await createResearchOastSession({
        engagement_id: engagementId,
        run_id: runId || undefined,
        ttl_minutes: Number.isFinite(parsedTtl) ? Math.min(240, Math.max(0, Math.trunc(parsedTtl))) : 15,
        ...credentials,
      });
      clearStepUp();
      setNotice(`${t('oastCreated')} (${res.session_id || res.id} — ${res.status})`);
      setJob(res.job_id ? {label: t('oastCreated'), id: res.job_id} : null);
      toast({title: t('oastCreated'), tone: 'success'});
      await loadSessions();
    } catch (err) {
      const message = handleErr(err, 'create');
      if (message) setError(message);
    } finally {
      setBusy('');
    }
  }

  async function retryStepUp() {
    const credentials = step.credentials;
    if (pendingStepAction !== 'create' || !credentials.approval_id || !credentials.approval_hash) return;
    step.setRetrying(true);
    try {
      await createSession(undefined, credentials);
    } finally {
      step.setRetrying(false);
    }
  }

  async function pollSession(id: string) {
    step.clearError();
    setCapError(null);
    setToolError('');
    setBusy(`poll-${id}`);
    try {
      const res = await pollResearchOastSession(id);
      setJob({label: t('oastPollQueued'), id: res.job_id});
    } catch (err) {
      const message = handleErr(err);
      if (message) setError(message);
    } finally {
      setBusy('');
    }
  }

  async function stopSession(id: string) {
    step.clearError();
    setCapError(null);
    setToolError('');
    setBusy(`stop-${id}`);
    try {
      const res = await stopResearchOastSession(id);
      setJob({label: t('oastStopQueued'), id: res.job_id});
      await loadSessions();
    } catch (err) {
      const message = handleErr(err);
      if (message) setError(message);
    } finally {
      setBusy('');
    }
  }

  async function loadInteractions(id: string) {
    setSelectedId(id);
    setInteractionsLoading(true);
    setInteractionsError('');
    try {
      const list = await listResearchOastInteractions(id);
      setInteractions(Array.isArray(list) ? list : []);
    } catch (err) {
      setInteractionsError(errorMessage(err));
      setInteractions([]);
    } finally {
      setInteractionsLoading(false);
    }
  }

  if (!ready) return <LoadingBlock label={t('loading')} />;
  if (!token) {
    return (
      <div className="space-y-3">
        <ErrorState title={t('authRequiredTitle')} message={t('authRequiredDescription')} />
        <ApiUnavailable />
      </div>
    );
  }
  if (!engagementId) return <EmptyState title={t('noEngagement')} />;

  return (
    <div className="space-y-5">
      <StepUpNotice
        error={step.error}
        engagementId={engagementId}
        approvalId={step.approvalId}
        approvalHash={step.approvalHash}
        onApprovalIdChange={step.setApprovalId}
        onApprovalHashChange={step.setApprovalHash}
        onRetry={() => void retryStepUp()}
        onClear={clearStepUp}
        retrying={step.retrying}
        idPrefix="research-oast-step-up"
      />
      <CapNotice error={capError} />
      {toolError ? <ToolUnavailableNotice message={toolError} /> : null}
      {job ? <JobNotice jobId={job.id} label={job.label} /> : null}
      {error ? (
        <ErrorState title={t('requestFailed')} message={error} onRetry={() => void loadSessions()} retryLabel={t('retry')} />
      ) : null}

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('oastCreateTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('oastDescription')}</p>
          </CardHeader>
          <CardContent>
            <form className="space-y-3" onSubmit={createSession}>
              <div className="space-y-1 sm:max-w-52">
                <label htmlFor="research-oast-ttl" className="text-xs text-muted">
                  {t('oastTtlLabel')}
                </label>
                <Input
                  id="research-oast-ttl"
                  type="number"
                  min={0}
                  max={240}
                  value={ttl}
                  onChange={(event) => setTtl(event.target.value)}
                />
              </div>
              <p className="rounded-none border border-warning/40 bg-warning/10 p-2 text-xs text-warning">
                {t('oastStepUpNote')}
              </p>
              {notice ? (
                <p role="status" className="text-xs text-success">
                  {notice}
                </p>
              ) : null}
              <Button type="submit" loading={busy === 'create'}>
                {t('oastCreateButton')}
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex-row items-center justify-between gap-2">
            <CardTitle as="h3">{t('oastTitle')}</CardTitle>
            <Button size="sm" variant="ghost" onClick={() => void loadSessions()}>
              {t('refresh')}
            </Button>
          </CardHeader>
          <CardContent className="space-y-2">
            <p className="text-xs text-muted">{t('oastDescription')}</p>
            {loading ? (
              <LoadingBlock label={t('loading')} />
            ) : sessions.length === 0 ? (
              <EmptyState title={t('oastSessionsEmpty')} />
            ) : (
              <div className="space-y-2">
                {sessions.map((session) => (
                  <div
                    key={session.id}
                    className={`rounded-none border p-3 text-xs ${
                      selectedId === session.id
                        ? 'border-primary bg-primary/5'
                        : 'border-border bg-surface-2'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 space-y-1">
                        <p className="break-all font-mono text-text">{session.id}</p>
                        <div className="flex flex-wrap items-center gap-2 text-muted">
                          <StatusBadge status={session.status} />
                          <span>
                            {t('oastSessionTtl')}: {session.ttl_seconds}
                          </span>
                          <span>
                            {t('oastSessionExpires')}: {formatDateTimeLocal(session.expires_at)}
                          </span>
                        </div>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => void loadInteractions(session.id)}
                        >
                          {t('oastLoadInteractions')}
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={busy === `poll-${session.id}`}
                          onClick={() => void pollSession(session.id)}
                        >
                          {t('oastPoll')}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          loading={busy === `stop-${session.id}`}
                          onClick={() => void stopSession(session.id)}
                        >
                          {t('oastStop')}
                        </Button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {selectedId ? (
        <Card>
          <CardHeader>
            <CardTitle as="h3">{t('oastInteractionsTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('oastInteractionsHint')}</p>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Badge tone="neutral">{selectedId}</Badge>
              <Button size="sm" variant="ghost" onClick={() => void loadInteractions(selectedId)}>
                {t('refresh')}
              </Button>
            </div>
            {interactionsError ? (
              <ErrorState
                title={t('requestFailed')}
                message={interactionsError}
                onRetry={() => void loadInteractions(selectedId)}
                retryLabel={t('retry')}
              />
            ) : interactionsLoading ? (
              <LoadingBlock label={t('loading')} />
            ) : interactions.length === 0 ? (
              <EmptyState title={t('oastInteractionsEmpty')} />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('oastProtocol')}</TableHead>
                    <TableHead>{t('oastTime')}</TableHead>
                    <TableHead>{t('oastCorrelation')}</TableHead>
                    <TableHead>{t('oastRawRef')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {interactions.map((item) => (
                    <TableRow key={item.id}>
                      <TableCell className="font-mono text-xs">{item.protocol || t('na')}</TableCell>
                      <TableCell className="text-xs">{formatDateTimeLocal(item.created_at)}</TableCell>
                      <TableCell className="break-all font-mono text-xs">{item.correlation_id || t('na')}</TableCell>
                      <TableCell className="break-all font-mono text-xs text-muted">
                        {item.raw_sha256 ? `sha256:${item.raw_sha256.slice(0, 16)}…` : t('na')}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
