'use client';

import {useCallback, useEffect, useMemo, useState, type FormEvent} from 'react';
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
  Input,
  Select,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
  useToast,
} from '@/components/ui';
import ApiUnavailable from '@/components/ApiUnavailable';
import {useUiMode} from '@/components/use-ui-mode';
import {
  ApiError,
  approveApproval,
  createServiceSession,
  createSessionAction,
  getSessionLogs,
  listEngagements,
  listSegments,
  listServiceProfiles,
  listSessionActions,
  listSessions,
  rotateSession,
  stopSession,
} from '@/lib/api';
import {
  SESSION_OPS,
  buildSessionActionBody,
  capFromError,
  metricKey,
  parseJsonObjectInput,
  serviceKindKey,
  sessionActionStatusKey,
  sessionHealthKey,
  sessionOpKey,
  sessionStatusKey,
  stepUpFromError,
} from '@/lib/servicesCloudUi.mjs';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  Engagement,
  Segment,
  ServiceProfile,
  ServiceSession,
  ServiceSessionAction,
} from '@/lib/types';

type StepUpState = {
  approvalId: string;
  approvalHash: string;
  requiredClasses: string[];
  reason: string;
  retry:
    | {kind: 'create'; payload: Record<string, unknown>}
    | {kind: 'action'; sessionId: string; payload: Record<string, unknown>}
    | {kind: 'rotate'; sessionId: string}
    | {kind: 'stop'; sessionId: string};
};

type CapNotice = {
  metric: string;
  limit?: number;
  value?: number;
};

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

function sessionMetadata(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw || '{}');
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function sessionServiceProfile(session: ServiceSession): string {
  const meta = sessionMetadata(session.metadata_json);
  const profile = meta.service_profile;
  return typeof profile === 'string' ? profile : '';
}

function sessionHealth(session: ServiceSession): string {
  const meta = sessionMetadata(session.metadata_json);
  const health = meta.health;
  if (health && typeof health === 'object' && !Array.isArray(health)) {
    const status = (health as {status?: unknown}).status;
    return typeof status === 'string' ? status : 'unknown';
  }
  return 'unknown';
}

function SessionsSkeleton({label}: {label: string}) {
  return (
    <div className="space-y-4" aria-busy="true">
      <p role="status" className="sr-only">
        {label}
      </p>
      <Skeleton className="h-24" />
      <Skeleton className="h-44" />
      <Skeleton className="h-36" />
    </div>
  );
}

export default function SessionsClient() {
  const t = useTranslations('Sessions');
  const locale = useLocale();
  const [mode] = useUiMode();
  const {token, ready} = useToken();
  const {toast} = useToast();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [engagementsLoaded, setEngagementsLoaded] = useState(false);
  const [engagementsError, setEngagementsError] = useState('');
  const [selectedEngagementId, setSelectedEngagementId] = useState('');

  const [profiles, setProfiles] = useState<ServiceProfile[]>([]);
  const [profilesLoading, setProfilesLoading] = useState(false);
  const [profilesLoaded, setProfilesLoaded] = useState(false);
  const [profilesError, setProfilesError] = useState('');

  const [segments, setSegments] = useState<Segment[]>([]);
  const [segmentsError, setSegmentsError] = useState('');
  const [selectedSegmentId, setSelectedSegmentId] = useState('');

  const [sessions, setSessions] = useState<ServiceSession[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [sessionsLoaded, setSessionsLoaded] = useState(false);
  const [sessionsError, setSessionsError] = useState('');

  const [selectedProfileName, setSelectedProfileName] = useState('');
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [stoppingSession, setStoppingSession] = useState<ServiceSession | null>(null);
  const [stopPending, setStopPending] = useState(false);

  const [actions, setActions] = useState<ServiceSessionAction[]>([]);
  const [actionsLoading, setActionsLoading] = useState(false);
  const [actionsError, setActionsError] = useState('');
  const [logsText, setLogsText] = useState('');
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState('');

  const [opValue, setOpValue] = useState('service_action');
  const [actionValue, setActionValue] = useState('');
  const [inputText, setInputText] = useState('{}');
  const [credentialRef, setCredentialRef] = useState('');
  const [actionFormError, setActionFormError] = useState('');
  const [submittingAction, setSubmittingAction] = useState(false);
  const [submittingCreate, setSubmittingCreate] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [createError, setCreateError] = useState('');

  const [stepUp, setStepUp] = useState<StepUpState | null>(null);
  const [approvingRetry, setApprovingRetry] = useState(false);
  const [capNotice, setCapNotice] = useState<CapNotice | null>(null);

  const [retryTick, setRetryTick] = useState(0);
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    const sync = () => {
      const engagement = queryParam('engagement_id');
      const session = queryParam('session');
      if (engagement) setSelectedEngagementId(engagement);
      setSelectedSessionId(session);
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
      setProfiles([]);
      setProfilesLoaded(false);
      setProfilesError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setEngagementsError('');
    setProfilesError('');
    setProfilesLoading(true);
    void Promise.allSettled([
      listEngagements({signal}),
      listServiceProfiles({signal}),
    ]).then(([engResult, profileResult]) => {
      if (signal.aborted) return;
      if (engResult.status === 'fulfilled') {
        const list = engResult.value;
        setEngagements(list);
        setEngagementsLoaded(true);
        const fromQuery = queryParam('engagement_id');
        const next = list.some((item) => item.id === fromQuery) ? fromQuery : (list[0]?.id ?? '');
        setSelectedEngagementId(next);
        if (next) updateQuery({engagement_id: next});
      } else {
        setEngagements([]);
        setEngagementsLoaded(true);
        setEngagementsError(errorMessage(engResult.reason));
      }
      if (profileResult.status === 'fulfilled') {
        const list = profileResult.value;
        setProfiles(list);
        setProfilesLoaded(true);
        setProfilesLoading(false);
        setSelectedProfileName((current) =>
          current && list.some((p) => p.name === current) ? current : (list[0]?.name ?? ''),
        );
      } else {
        setProfiles([]);
        setProfilesLoaded(true);
        setProfilesLoading(false);
        setProfilesError(errorMessage(profileResult.reason));
      }
    });
    return () => controller.abort();
  }, [ready, token, retryTick]);

  const boundLogsAndActions = useCallback((list: ServiceSession[], fromQuery: string) => {
    if (!fromQuery || !list.some((item) => item.id === fromQuery)) {
      if (fromQuery) updateQuery({session: null});
      setSelectedSessionId('');
      return;
    }
    setSelectedSessionId(fromQuery);
  }, []);

  useEffect(() => {
    if (!ready || !token || !selectedEngagementId) {
      setSegments([]);
      setSegmentsError('');
      setSessions([]);
      setSessionsLoaded(false);
      setSessionsError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setSessionsLoading(true);
    setSessionsError('');
    setSegmentsError('');
    void Promise.allSettled([
      listSegments(selectedEngagementId, {signal}),
      listSessions(selectedEngagementId, {signal}),
    ]).then(([segResult, sessionResult]) => {
      if (signal.aborted) return;
      if (segResult.status === 'fulfilled') {
        const segs = segResult.value;
        setSegments(segs);
        setSelectedSegmentId((current) =>
          current && segs.some((seg) => seg.id === current) ? current : (segs[0]?.id ?? ''),
        );
      } else {
        setSegments([]);
        setSegmentsError(errorMessage(segResult.reason));
      }
      if (sessionResult.status === 'fulfilled') {
        const list = sessionResult.value;
        setSessions(list);
        const fromQuery = queryParam('session');
        boundLogsAndActions(list, fromQuery);
      } else {
        setSessions([]);
        setSessionsError(errorMessage(sessionResult.reason));
      }
      setSessionsLoaded(true);
      setSessionsLoading(false);
    });
    return () => controller.abort();
  }, [ready, token, selectedEngagementId, reloadTick, retryTick]);

  useEffect(() => {
    if (!ready || !token || !selectedSessionId) {
      setActions([]);
      setActionsError('');
      setActionsLoading(false);
      setLogsText('');
      setLogsError('');
      setLogsLoading(false);
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setActionsLoading(true);
    setActionsError('');
    setLogsLoading(true);
    setLogsError('');
    void Promise.allSettled([
      listSessionActions(selectedSessionId, {signal}),
      getSessionLogs(selectedSessionId, {signal}),
    ]).then(([actionResult, logResult]) => {
      if (signal.aborted) return;
      if (actionResult.status === 'fulfilled') {
        setActions(actionResult.value);
      } else {
        setActions([]);
        setActionsError(errorMessage(actionResult.reason));
      }
      setActionsLoading(false);
      if (logResult.status === 'fulfilled') {
        setLogsText(logResult.value);
      } else if (logResult.reason instanceof ApiError && logResult.reason.status === 404) {
        setLogsText('');
      } else {
        setLogsText('');
        setLogsError(errorMessage(logResult.reason));
      }
      setLogsLoading(false);
    });
    return () => controller.abort();
  }, [ready, token, selectedSessionId, reloadTick, retryTick]);

  const selectedEngagement = useMemo(
    () => engagements.find((item) => item.id === selectedEngagementId) ?? null,
    [engagements, selectedEngagementId],
  );
  const selectedProfile = useMemo(
    () => profiles.find((item) => item.name === selectedProfileName) ?? null,
    [profiles, selectedProfileName],
  );
  const selectedSession = useMemo(
    () => sessions.find((item) => item.id === selectedSessionId) ?? null,
    [sessions, selectedSessionId],
  );
  const selectedSessionProfile = useMemo(() => {
    if (!selectedSession) return null;
    const name = sessionServiceProfile(selectedSession);
    return profiles.find((item) => item.name === name) ?? null;
  }, [profiles, selectedSession]);

  const groupedProfiles = useMemo(() => {
    const groups: Record<string, ServiceProfile[]> = {c2: [], pivot: [], service: []};
    for (const profile of profiles) {
      const key = profile.kind === 'c2' || profile.kind === 'pivot' ? profile.kind : 'service';
      groups[key].push(profile);
    }
    return groups;
  }, [profiles]);

  const actionOptions = useMemo(() => {
    if (opValue === 'service_action') {
      return selectedSessionProfile?.allowed_actions ?? [];
    }
    return [];
  }, [opValue, selectedSessionProfile]);

  const statusText = useCallback(
    (status: string) => {
      const key = sessionStatusKey(status);
      return key ? t(key as 'statusRunning') : humanizeEnum(status);
    },
    [t],
  );
  const healthText = useCallback(
    (health: string) => {
      const key = sessionHealthKey(health);
      return t(key as 'healthHealthy');
    },
    [t],
  );
  const kindText = useCallback(
    (kind: string) => {
      const key = serviceKindKey(kind);
      return key ? t(key as 'kindC2') : humanizeEnum(kind);
    },
    [t],
  );
  const opText = useCallback(
    (op: string) => {
      const key = sessionOpKey(op);
      return key ? t(key as 'opStart') : humanizeEnum(op);
    },
    [t],
  );
  const actionStatusText = useCallback(
    (status: string) => {
      const key = sessionActionStatusKey(status);
      return key ? t(key as 'actionStatusDone') : humanizeEnum(status);
    },
    [t],
  );
  const capMetricText = useCallback(
    (metric: string) => {
      const key = metricKey(metric);
      return key ? t(key as 'capMetricSessions') : humanizeEnum(metric);
    },
    [t],
  );

  function selectEngagement(nextId: string) {
    if (nextId === selectedEngagementId) return;
    setSelectedEngagementId(nextId);
    setSegments([]);
    setSelectedSegmentId('');
    setSessions([]);
    setSessionsLoaded(false);
    setSessionsError('');
    setSelectedSessionId('');
    setActions([]);
    setLogsText('');
    setStepUp(null);
    setCapNotice(null);
    setCreateError('');
    setActionFormError('');
    updateQuery({engagement_id: nextId || null, session: null});
  }

  function selectProfile(profile: ServiceProfile) {
    setSelectedProfileName(profile.name);
    setCreateError('');
    setCapNotice(null);
  }

  function selectSession(sessionId: string) {
    setSelectedSessionId(sessionId);
    setActionFormError('');
    setStepUp(null);
    updateQuery({session: sessionId || null});
  }

  function mutationError(err: unknown, fallbackKey: 'sessionCreateError' | 'actionError'): string {
    if (err instanceof ApiError) {
      if (err.code === 'lab_only_denied') return t('labOnlyDenied');
      if (err.code === 'lab_default_denied') return t('labDefaultDenied');
      if (err.code === 'policy_denied') return t('policyDenied');
      if (err.code === 'approval_hash_mismatch') return t('approvalHashMismatch');
      if (err.code === 'approval_consumed') return t('approvalConsumed');
      if (err.code === 'conflict' && /expired/i.test(err.message)) return t('approvalExpired');
      if (err.code === 'unavailable' || err.code === 'requestError') return t(fallbackKey);
    }
    return errorMessage(err);
  }

  function handleMutationError(
    err: unknown,
    retry: StepUpState['retry'],
    fallbackKey: 'sessionCreateError' | 'actionError',
  ) {
    const step = stepUpFromError(err);
    if (step) {
      setStepUp({...step, retry});
      setCapNotice(null);
      return;
    }
    const cap = capFromError(err);
    if (cap) {
      setCapNotice(cap);
      setStepUp(null);
      toast({
        title: t('capReachedTitle'),
        description: t('capReachedDescription', {
          metric: capMetricText(cap.metric),
          limit: cap.limit ?? 0,
        }),
        tone: 'danger',
      });
      return;
    }
    const message = mutationError(err, fallbackKey);
    if (fallbackKey === 'sessionCreateError') setCreateError(message);
    else setActionFormError(message);
    toast({title: t(fallbackKey), description: message, tone: 'danger'});
  }

  async function executeCreate(payload: Record<string, unknown>, approval?: {approval_id: string; approval_hash: string}) {
    if (!selectedEngagementId) return;
    setCreateError('');
    setSubmittingCreate(true);
    try {
      const result = await createServiceSession({
        engagement_id: selectedEngagementId,
        service_profile: String(payload.service_profile ?? ''),
        segment_id: String(payload.segment_id ?? ''),
        kind: typeof payload.kind === 'string' ? payload.kind : undefined,
        image_ref: typeof payload.image_ref === 'string' ? payload.image_ref : undefined,
        ...(approval ?? {}),
      });
      setStepUp(null);
      setCapNotice(null);
      toast({title: t('sessionCreated'), tone: 'success'});
      const newSessionId = result.session?.id ?? '';
      if (newSessionId) {
        setSelectedSessionId(newSessionId);
        updateQuery({session: newSessionId});
      }
      setReloadTick((value) => value + 1);
    } catch (err) {
      handleMutationError(err, {kind: 'create', payload}, 'sessionCreateError');
    } finally {
      setSubmittingCreate(false);
    }
  }

  async function submitStart(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedProfile || !selectedSegmentId) return;
    await executeCreate({
      service_profile: selectedProfile.name,
      segment_id: selectedSegmentId,
      kind: selectedProfile.kind,
      image_ref: selectedProfile.image_ref,
    });
  }

  async function executeAction(
    sessionId: string,
    payload: Record<string, unknown>,
    approval?: {approval_id: string; approval_hash: string},
  ) {
    setActionFormError('');
    setSubmittingAction(true);
    try {
      await createSessionAction(sessionId, {
        op: String(payload.op ?? ''),
        action: typeof payload.action === 'string' && payload.action ? payload.action : undefined,
        input:
          payload.input && typeof payload.input === 'object' && !Array.isArray(payload.input)
            ? (payload.input as Record<string, unknown>)
            : {},
        credential_ref:
          typeof payload.credential_ref === 'string' && payload.credential_ref
            ? payload.credential_ref
            : undefined,
        ...(approval ?? {}),
      });
      setStepUp(null);
      setCapNotice(null);
      setInputText('{}');
      setCredentialRef('');
      toast({title: t('actionQueued'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      handleMutationError(err, {kind: 'action', sessionId, payload}, 'actionError');
    } finally {
      setSubmittingAction(false);
    }
  }

  async function submitAction(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedSessionId) return;
    if (opValue === 'service_action' && actionValue.trim() === '') {
      setActionFormError(t('actionName'));
      return;
    }
    const parsed = parseJsonObjectInput(inputText);
    if (!parsed.ok) {
      setActionFormError(
        parsed.error === 'object' ? t('inputJsonObjectRequired') : t('inputJsonInvalid'),
      );
      return;
    }
    const payload = buildSessionActionBody({
      op: opValue,
      action: opValue === 'service_action' ? actionValue : '',
      input: parsed.value ?? {},
      credentialRef,
    });
    await executeAction(selectedSessionId, payload);
  }

  async function executeRotate(sessionId: string, approval?: {approval_id: string; approval_hash: string}) {
    setActionFormError('');
    setRotating(true);
    try {
      await rotateSession(sessionId, approval ?? {});
      setStepUp(null);
      setCapNotice(null);
      toast({title: t('sessionRotated'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      handleMutationError(err, {kind: 'rotate', sessionId}, 'actionError');
    } finally {
      setRotating(false);
    }
  }

  async function executeStop(sessionId: string, approval?: {approval_id: string; approval_hash: string}) {
    setStopPending(true);
    try {
      await stopSession(sessionId, approval ?? {});
      setStoppingSession(null);
      setStepUp(null);
      setCapNotice(null);
      toast({title: t('sessionStopped'), tone: 'success'});
      setReloadTick((value) => value + 1);
    } catch (err) {
      const step = stepUpFromError(err);
      if (step) {
        setStoppingSession(null);
        setStepUp({...step, retry: {kind: 'stop', sessionId}});
        setCapNotice(null);
      } else {
        setStoppingSession(null);
        const cap = capFromError(err);
        if (cap) {
          setCapNotice(cap);
          toast({
            title: t('capReachedTitle'),
            description: t('capReachedDescription', {
              metric: capMetricText(cap.metric),
              limit: cap.limit ?? 0,
            }),
            tone: 'danger',
          });
        } else {
          const message = mutationError(err, 'actionError');
          setActionFormError(message);
          toast({title: t('sessionActionError'), description: message, tone: 'danger'});
        }
      }
    } finally {
      setStopPending(false);
    }
  }

  async function approveAndRetry() {
    const current = stepUp;
    if (!current) return;
    setApprovingRetry(true);
    try {
      await approveApproval(current.approvalId, 'approved from Sessions / C2');
      const approval = {
        approval_id: current.approvalId,
        approval_hash: current.approvalHash,
      };
      if (current.retry.kind === 'create') {
        await executeCreate(current.retry.payload, approval);
      } else if (current.retry.kind === 'action') {
        await executeAction(current.retry.sessionId, current.retry.payload, approval);
      } else if (current.retry.kind === 'rotate') {
        await executeRotate(current.retry.sessionId, approval);
      } else {
        await executeStop(current.retry.sessionId, approval);
      }
    } catch (err) {
      setActionFormError(mutationError(err, 'actionError'));
      toast({title: t('actionError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setApprovingRetry(false);
    }
  }

  async function confirmStopSession() {
    const target = stoppingSession;
    if (!target) return;
    await executeStop(target.id);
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
          loading={sessionsLoading}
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
      <div className="space-y-6" data-testid="sessions-page">
        {header}
        <SessionsSkeleton label={t('loading')} />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6" data-testid="sessions-page">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  if (engagementsError) {
    return (
      <div className="space-y-6" data-testid="sessions-page">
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
      <div className="space-y-6" data-testid="sessions-page">
        {header}
        <SessionsSkeleton label={t('loading')} />
      </div>
    );
  }

  if (engagements.length === 0) {
    return (
      <div className="space-y-6" data-testid="sessions-page">
        {header}
        <EmptyState title={t('noEngagements')} description={t('noEngagementsHint')} />
      </div>
    );
  }

  return (
    <div className="space-y-6" data-testid="sessions-page">
      {header}

      <div
        role="note"
        className="rounded-card border border-warning/40 bg-warning/10 p-3 text-xs text-warning"
      >
        <p className="font-semibold">{t('securityWarningTitle')}</p>
        <p>{t('securityWarning')}</p>
      </div>

      {stepUp ? (
        <Card>
          <CardHeader>
            <CardTitle>{t('stepUpTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('stepUpDescription')}</p>
          </CardHeader>
          <CardContent className="space-y-3">
            <dl className="grid gap-3 text-xs sm:grid-cols-2">
              <div className="min-w-0">
                <dt className="text-muted">{t('approvalId')}</dt>
                <dd className="break-all font-mono text-text">{stepUp.approvalId}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-muted">{t('approvalHash')}</dt>
                <dd className="break-all font-mono text-text">{stepUp.approvalHash}</dd>
              </div>
              <div className="min-w-0">
                <dt className="text-muted">{t('requiredClasses')}</dt>
                <dd className="break-words text-text">
                  {stepUp.requiredClasses.length > 0 ? stepUp.requiredClasses.join(', ') : '—'}
                </dd>
              </div>
              <div className="min-w-0">
                <dt className="text-muted">{t('reason')}</dt>
                <dd className="break-words text-text">{stepUp.reason || '—'}</dd>
              </div>
            </dl>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                size="sm"
                loading={approvingRetry}
                onClick={() => void approveAndRetry()}
              >
                {approvingRetry ? t('approving') : t('approveAndRetry')}
              </Button>
              <Link
                href={{
                  pathname: '/approvals',
                  query: {engagement_id: selectedEngagementId, id: stepUp.approvalId},
                }}
                className="text-xs font-medium text-primary hover:underline"
              >
                {t('openApprovals')}
              </Link>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {capNotice ? (
        <div role="alert" className="rounded-card border border-danger/40 bg-danger/10 p-3 text-xs text-danger">
          <p className="font-semibold">{t('capReachedTitle')}</p>
          <p>
            {t('capReachedDescription', {
              metric: capMetricText(capNotice.metric),
              limit: capNotice.limit ?? 0,
            })}
          </p>
        </div>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>{t('engagementTitle')}</CardTitle>
          <p className="text-xs text-muted">{t('engagementHint')}</p>
        </CardHeader>
        <CardContent className="space-y-2">
          <div className="max-w-md space-y-1">
            <label htmlFor="sessions-engagement" className="block text-xs font-medium text-muted">
              {t('selectEngagement')}
            </label>
            <Select
              id="sessions-engagement"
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
              <CardTitle>{t('profilesTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('profilesHint')}</p>
            </CardHeader>
            <CardContent className="space-y-5">
              {profilesError ? (
                <ErrorState
                  title={t('profilesLoadError')}
                  message={profilesError}
                  onRetry={() => setRetryTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : profilesLoading || !profilesLoaded ? (
                <Skeleton className="h-32" />
              ) : (
                (['c2', 'pivot', 'service'] as const).map((groupKey) => {
                  const items = groupedProfiles[groupKey];
                  if (items.length === 0) return null;
                  const groupTitleKey =
                    groupKey === 'c2' ? 'groupC2' : groupKey === 'pivot' ? 'groupPivot' : 'groupService';
                  return (
                    <section key={groupKey} className="space-y-3" aria-label={t(groupTitleKey)}>
                      <h3 className="text-sm font-semibold text-text">{t(groupTitleKey)}</h3>
                      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                        {items.map((profile) => {
                          const active = profile.name === selectedProfileName;
                          const kindKey = serviceKindKey(profile.kind);
                          return (
                            <article
                              key={profile.name}
                              className={`space-y-2 rounded-card border p-3 ${
                                active ? 'border-primary bg-primary/5' : 'border-border bg-surface-2/40'
                              }`}
                            >
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-sm font-semibold text-text">{profile.name}</span>
                                <Badge tone="info">
                                  {kindKey ? t(kindKey as 'kindC2') : humanizeEnum(profile.kind)}
                                </Badge>
                                {profile.lab_only ? (
                                  <Badge tone="danger">{t('badgeLabOnly')}</Badge>
                                ) : null}
                                {profile.requires_lab_default ? (
                                  <Badge tone="warning">{t('badgeLabDefault')}</Badge>
                                ) : null}
                              </div>
                              <p className="break-all font-mono text-[11px] text-muted">
                                {t('imageRef')}: {profile.image_ref}
                              </p>
                              <dl className="grid grid-cols-2 gap-2 text-xs">
                                <div>
                                  <dt className="text-muted">{t('stepUpClass')}</dt>
                                  <dd className="break-words text-text">{profile.step_up_class}</dd>
                                </div>
                                <div>
                                  <dt className="text-muted">{t('ttlMinutes')}</dt>
                                  <dd className="text-text">{profile.ttl_minutes}</dd>
                                </div>
                              </dl>
                              <div className="space-y-1 text-xs">
                                <p className="text-muted">{t('capabilities')}</p>
                                <div className="flex flex-wrap gap-1">
                                  {profile.requires_capabilities.length > 0 ? (
                                    profile.requires_capabilities.map((cap) => (
                                      <Badge key={cap} tone="warning">
                                        {cap}
                                      </Badge>
                                    ))
                                  ) : (
                                    <span className="text-muted">{t('capabilitiesNone')}</span>
                                  )}
                                </div>
                              </div>
                              <div className="space-y-1 text-xs">
                                <p className="text-muted">{t('allowedActions')}</p>
                                <p className="break-words font-mono text-[11px] text-text">
                                  {profile.allowed_actions.join(', ')}
                                </p>
                              </div>
                              {profile.license_note ? (
                                <p className="text-[11px] text-muted">{profile.license_note}</p>
                              ) : null}
                              <Button
                                type="button"
                                size="sm"
                                variant={active ? 'primary' : 'secondary'}
                                aria-pressed={active}
                                onClick={() => selectProfile(profile)}
                              >
                                {active ? t('selectedProfile') : t('useProfile')}
                              </Button>
                            </article>
                          );
                        })}
                      </div>
                    </section>
                  );
                })
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t('startTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('startHint')}</p>
            </CardHeader>
            <CardContent>
              <form className="space-y-4" onSubmit={submitStart}>
                <div className="grid gap-4 sm:grid-cols-2">
                  <div className="space-y-1">
                    <span className="block text-xs font-medium text-muted">{t('serviceProfile')}</span>
                    <p className="text-sm text-text">
                      {selectedProfile ? selectedProfile.name : t('chooseProfile')}
                    </p>
                  </div>
                  <div className="space-y-1">
                    <label htmlFor="sessions-segment" className="block text-xs font-medium text-muted">
                      {t('segment')}
                    </label>
                    {segmentsError ? (
                      <p role="alert" className="text-xs text-danger">{segmentsError}</p>
                    ) : segments.length === 0 ? (
                      <p className="text-xs text-muted">{t('chooseSegment')}</p>
                    ) : (
                      <Select
                        id="sessions-segment"
                        value={selectedSegmentId}
                        onChange={(event) => setSelectedSegmentId(event.target.value)}
                      >
                        {segments.map((seg) => (
                          <option key={seg.id} value={seg.id}>
                            {seg.name} ({seg.cidr})
                          </option>
                        ))}
                      </Select>
                    )}
                  </div>
                </div>
                {createError ? (
                  <p role="alert" className="text-sm text-danger">{createError}</p>
                ) : null}
                <Button
                  type="submit"
                  size="sm"
                  loading={submittingCreate}
                  disabled={!selectedProfile || !selectedSegmentId}
                >
                  {submittingCreate ? t('starting') : t('startSession')}
                </Button>
              </form>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>{t('sessionsTitle')}</CardTitle>
              <p className="text-xs text-muted">{t('sessionsHint')}</p>
            </CardHeader>
            <CardContent className="space-y-4">
              {sessionsError ? (
                <ErrorState
                  title={t('sessionsLoadError')}
                  message={sessionsError}
                  onRetry={() => setReloadTick((value) => value + 1)}
                  retryLabel={t('retry')}
                />
              ) : sessionsLoading && !sessionsLoaded ? (
                <Skeleton className="h-28" />
              ) : sessions.length === 0 ? (
                <EmptyState title={t('sessionsEmpty')} description={t('sessionsEmptyHint')} />
              ) : (
                <div className="overflow-x-auto">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t('session')}</TableHead>
                        <TableHead>{t('profile')}</TableHead>
                        <TableHead>{t('kind')}</TableHead>
                        <TableHead>{t('status')}</TableHead>
                        <TableHead>{t('health')}</TableHead>
                        <TableHead>{t('expires')}</TableHead>
                        <TableHead>{t('op')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {sessions.map((session) => {
                        const profileName = sessionServiceProfile(session);
                        const health = sessionHealth(session);
                        return (
                          <TableRow key={session.id}>
                            <TableCell className="break-all font-mono text-[11px]">
                              {session.id}
                            </TableCell>
                            <TableCell className="text-xs">{profileName || '—'}</TableCell>
                            <TableCell className="text-xs">{kindText(session.kind)}</TableCell>
                            <TableCell>
                              <Badge tone={statusTone(session.status)}>
                                {statusText(session.status)}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              <Badge tone={statusTone(health)}>{healthText(health)}</Badge>
                            </TableCell>
                            <TableCell className="text-xs text-muted">
                              {formatDateTimeLocal(session.expires_at, locale)}
                            </TableCell>
                            <TableCell>
                              <div className="flex flex-wrap gap-1.5">
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="secondary"
                                  aria-pressed={session.id === selectedSessionId}
                                  onClick={() => selectSession(session.id)}
                                >
                                  {t('selectSession')}
                                </Button>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="secondary"
                                  loading={rotating && session.id === selectedSessionId}
                                  disabled={session.status !== 'running'}
                                  onClick={() => void executeRotate(session.id)}
                                >
                                  {t('rotateSession')}
                                </Button>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="danger"
                                  disabled={session.status === 'cleaned'}
                                  onClick={() => setStoppingSession(session)}
                                >
                                  {t('stopSession')}
                                </Button>
                              </div>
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

          {!selectedSession ? (
            <EmptyState title={t('noSessionSelected')} />
          ) : (
            <>
              <Card>
                <CardHeader>
                  <CardTitle>{t('sessionDetails')}</CardTitle>
                </CardHeader>
                <CardContent>
                  <dl className="grid gap-3 text-xs sm:grid-cols-3">
                    <div>
                      <dt className="text-muted">{t('session')}</dt>
                      <dd className="break-all font-mono text-text">{selectedSession.id}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('profile')}</dt>
                      <dd className="text-text">{sessionServiceProfile(selectedSession) || '—'}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('status')}</dt>
                      <dd>
                        <Badge tone={statusTone(selectedSession.status)}>
                          {statusText(selectedSession.status)}
                        </Badge>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('health')}</dt>
                      <dd>
                        <Badge tone={statusTone(sessionHealth(selectedSession))}>
                          {healthText(sessionHealth(selectedSession))}
                        </Badge>
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('runId')}</dt>
                      <dd className="break-all font-mono text-text">{selectedSession.run_id || '—'}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('segmentId')}</dt>
                      <dd className="break-all font-mono text-text">{selectedSession.segment_id || '—'}</dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('expires')}</dt>
                      <dd className="text-text">
                        {formatDateTimeLocal(selectedSession.expires_at, locale)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('createdAt')}</dt>
                      <dd className="text-text">
                        {formatDateTimeLocal(selectedSession.created_at, locale)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-muted">{t('nodeId')}</dt>
                      <dd className="break-all font-mono text-text">{selectedSession.node_id || '—'}</dd>
                    </div>
                  </dl>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle>{t('actionFormTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('actionFormHint')}</p>
                </CardHeader>
                <CardContent>
                  <form className="space-y-4" onSubmit={submitAction}>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <div className="space-y-1">
                        <label htmlFor="sessions-action-op" className="block text-xs font-medium text-muted">
                          {t('op')}
                        </label>
                        <Select
                          id="sessions-action-op"
                          value={opValue}
                          onChange={(event) => setOpValue(event.target.value)}
                        >
                          {SESSION_OPS.map((op) => (
                            <option key={op} value={op}>
                              {opText(op)}
                            </option>
                          ))}
                        </Select>
                      </div>
                      {opValue === 'service_action' ? (
                        <div className="space-y-1">
                          <label htmlFor="sessions-action-name" className="block text-xs font-medium text-muted">
                            {t('actionName')}
                          </label>
                          {actionOptions.length > 0 ? (
                            <Select
                              id="sessions-action-name"
                              value={actionValue}
                              onChange={(event) => setActionValue(event.target.value)}
                            >
                              <option value="">{t('actionName')}</option>
                              {actionOptions.map((name) => (
                                <option key={name} value={name}>
                                  {humanizeEnum(name)}
                                </option>
                              ))}
                            </Select>
                          ) : (
                            <Input
                              id="sessions-action-name"
                              value={actionValue}
                              onChange={(event) => setActionValue(event.target.value)}
                            />
                          )}
                        </div>
                      ) : null}
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="sessions-action-input" className="block text-xs font-medium text-muted">
                        {t('inputJson')}
                      </label>
                      <Textarea
                        id="sessions-action-input"
                        rows={4}
                        value={inputText}
                        onChange={(event) => setInputText(event.target.value)}
                      />
                    </div>
                    <div className="space-y-1">
                      <label htmlFor="sessions-action-cred" className="block text-xs font-medium text-muted">
                        {t('credentialRef')}
                      </label>
                      <Input
                        id="sessions-action-cred"
                        value={credentialRef}
                        onChange={(event) => setCredentialRef(event.target.value)}
                      />
                      <p className="text-xs text-muted">{t('credentialRefHint')}</p>
                    </div>
                    {actionFormError ? (
                      <p role="alert" className="text-sm text-danger">{actionFormError}</p>
                    ) : null}
                    <Button type="submit" size="sm" loading={submittingAction}>
                      {submittingAction ? t('submitting') : t('submitAction')}
                    </Button>
                  </form>
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle>{t('actionLogTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('actionLogHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {actionsError ? (
                    <ErrorState
                      title={t('actionLogLoadError')}
                      message={actionsError}
                      onRetry={() => setReloadTick((value) => value + 1)}
                      retryLabel={t('retry')}
                    />
                  ) : actionsLoading && actions.length === 0 ? (
                    <Skeleton className="h-24" />
                  ) : actions.length === 0 ? (
                    <p className="text-xs text-muted">{t('actionLogEmpty')}</p>
                  ) : (
                    <ul className="space-y-2">
                      {actions.map((action) => (
                        <li
                          key={action.id}
                          className="rounded-card border border-border bg-surface-2/40 px-3 py-2.5"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="break-words text-sm font-medium text-text">
                              {humanizeEnum(action.action)}
                            </span>
                            <Badge tone={statusTone(action.status)}>
                              {actionStatusText(action.status)}
                            </Badge>
                            <span className="break-all font-mono text-[11px] text-muted">
                              {action.id}
                            </span>
                          </div>
                          <dl className="mt-1 grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
                            <div>
                              <dt className="inline text-muted">{t('approvalId')}: </dt>
                              <dd className="inline break-all font-mono text-text">
                                {action.approval_id || '—'}
                              </dd>
                            </div>
                            <div>
                              <dt className="inline text-muted">{t('outputArtifact')}: </dt>
                              <dd className="inline break-all font-mono text-text">
                                {action.output_artifact_id || '—'}
                              </dd>
                            </div>
                          </dl>
                          {action.error ? (
                            <p className="mt-1 break-words text-xs text-danger">{action.error}</p>
                          ) : null}
                          {mode === 'advanced' && action.input_json && action.input_json !== '{}' ? (
                            <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface p-2 font-mono text-[11px] text-text">
                              {action.input_json}
                            </pre>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  )}
                </CardContent>
              </Card>

              {mode === 'advanced' ? (
              <Card>
                <CardHeader>
                  <CardTitle>{t('logsTitle')}</CardTitle>
                  <p className="text-xs text-muted">{t('logsHint')}</p>
                </CardHeader>
                <CardContent className="space-y-3">
                  {logsError ? (
                    <ErrorState
                      title={t('logsLoadError')}
                      message={logsError}
                      onRetry={() => setReloadTick((value) => value + 1)}
                      retryLabel={t('retry')}
                    />
                  ) : logsLoading ? (
                    <Skeleton className="h-24" />
                  ) : logsText.trim() === '' ? (
                    <p className="text-xs text-muted">{t('logsEmpty')}</p>
                  ) : (
                    <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-card border border-border bg-surface p-2.5 font-mono text-xs text-text">
                      {logsText}
                    </pre>
                  )}
                </CardContent>
              </Card>
              ) : null}
            </>
          )}
        </>
      )}

      <ConfirmDialog
        open={Boolean(stoppingSession)}
        title={t('stopConfirmTitle')}
        description={t('stopConfirmDescription', {session: stoppingSession?.id || ''})}
        confirmLabel={t('stopConfirm')}
        loading={stopPending}
        onConfirm={() => void confirmStopSession()}
        onCancel={() => {
          if (!stopPending) setStoppingSession(null);
        }}
      />
    </div>
  );
}
