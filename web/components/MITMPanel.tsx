'use client';

import {useCallback, useEffect, useState, type FormEvent} from 'react';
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
  Input,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  useToast,
} from '@/components/ui';
import {
  createMITMSession,
  listMITMSessionsForEngagement,
  stopMITMSession,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {mitmCanStop, statusLabelKey} from '@/lib/v4Platform.mjs';
import type {MITMSession} from '@/lib/types';

type MITMPanelProps = {
  engagementId: string;
};

export default function MITMPanel({engagementId}: MITMPanelProps) {
  const t = useTranslations('PlatformLabs');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [sessions, setSessions] = useState<MITMSession[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);
  const [busyId, setBusyId] = useState('');

  const [targetId, setTargetId] = useState('');
  const [appArtifactId, setAppArtifactId] = useState('');
  const [profile, setProfile] = useState('lab-mitm');
  const [targetUrl, setTargetUrl] = useState('');
  const [approvalId, setApprovalId] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState('');

  function statusText(value: string): string {
    const key = statusLabelKey(value);
    return key ? tPlatforms(key) : humanizeEnum(value);
  }

  const load = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setSessions([]);
        setLoaded(false);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const rows = await listMITMSessionsForEngagement(engagementId, {signal});
        if (signal?.aborted) return;
        setSessions(Array.isArray(rows) ? rows : []);
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if ((err as {name?: string})?.name === 'AbortError') return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [engagementId, token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [ready, load, tick]);

  async function handleStart(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setStarting(true);
    setStartError('');
    try {
      const created = await createMITMSession(engagementId, {
        target_id: targetId.trim() || undefined,
        app_artifact_id: appArtifactId.trim() || undefined,
        profile: profile.trim() || 'lab-mitm',
        target_url: targetUrl.trim() || undefined,
        approval_id: approvalId.trim() || undefined,
      });
      setSessions((current) => [created, ...current.filter((item) => item.id !== created.id)]);
      setTargetId('');
      setAppArtifactId('');
      setTargetUrl('');
      setApprovalId('');
      toast({title: t('mitmStarted'), tone: 'success'});
    } catch (err) {
      setStartError(errorMessage(err));
    } finally {
      setStarting(false);
    }
  }

  async function handleStop(session: MITMSession) {
    setBusyId(session.id);
    try {
      const updated = await stopMITMSession(session.id);
      setSessions((current) =>
        current.map((item) => (item.id === updated.id ? updated : item)),
      );
      toast({title: t('mitmStopped'), tone: 'success'});
    } catch (err) {
      toast({title: t('mitmStopError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setBusyId('');
    }
  }

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-36" />
      </div>
    );
  }

  return (
    <section className="space-y-4" aria-labelledby="platform-mitm-heading">
      <header className="space-y-1">
        <h2 id="platform-mitm-heading" className="text-lg font-semibold text-text">
          {t('mitmTitle')}
        </h2>
        <p className="text-sm text-muted">{t('mitmHint')}</p>
      </header>

      <Card>
        <CardHeader>
          <CardTitle as="h3">{t('mitmSessionsTitle')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {error && !loaded ? (
            <ErrorState
              title={t('mitmLoadErrorTitle')}
              message={error}
              onRetry={() => setTick((value) => value + 1)}
            />
          ) : !loaded && loading ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('loading')}
              </p>
              <Skeleton className="h-20" />
            </div>
          ) : sessions.length === 0 ? (
            <EmptyState title={t('mitmEmpty')} />
          ) : (
            <>
              {error ? (
                <ErrorState
                  title={t('mitmLoadErrorTitle')}
                  message={error}
                  onRetry={() => setTick((value) => value + 1)}
                />
              ) : null}
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('mitmSessionId')}</TableHead>
                    <TableHead>{t('mitmStatus')}</TableHead>
                    <TableHead>{t('mitmProfile')}</TableHead>
                    <TableHead>{t('mitmCARef')}</TableHead>
                    <TableHead>{t('mitmCaptureArtifact')}</TableHead>
                    <TableHead>{t('mitmCreatedAt')}</TableHead>
                    <TableHead>
                      <span className="sr-only">{tPlatforms('columnActions')}</span>
                    </TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sessions.map((session) => {
                    const busy = busyId === session.id;
                    return (
                      <TableRow key={session.id}>
                        <TableCell className="break-all font-mono text-xs">{session.id}</TableCell>
                        <TableCell>
                          <Badge tone={statusTone(session.status)}>{statusText(session.status)}</Badge>
                          {session.error_code ? (
                            <div className="mt-1 break-all font-mono text-xs text-danger">
                              {session.error_code}
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell className="text-xs">{session.profile || '—'}</TableCell>
                        <TableCell className="break-all text-xs">{session.ca_ref || '—'}</TableCell>
                        <TableCell className="break-all font-mono text-xs">
                          {session.capture_artifact_id || '—'}
                        </TableCell>
                        <TableCell className="text-xs text-muted">
                          {session.created_at
                            ? formatDateTimeLocal(session.created_at, locale)
                            : '—'}
                        </TableCell>
                        <TableCell>
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={busy}
                            disabled={busyId !== '' || !mitmCanStop(session.status)}
                            onClick={() => void handleStop(session)}
                          >
                            {busy ? t('mitmStopping') : t('mitmStop')}
                          </Button>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </>
          )}

          <form onSubmit={handleStart} noValidate className="space-y-3 rounded-card border border-border bg-surface-2/40 p-3">
            <div className="text-sm font-semibold text-text">{t('mitmStart')}</div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <div className="space-y-1">
                <label htmlFor="platform-mitm-target" className="text-xs font-medium text-muted">
                  {t('mitmTargetId')}
                </label>
                <Input id="platform-mitm-target" value={targetId} onChange={(event) => setTargetId(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-mitm-artifact" className="text-xs font-medium text-muted">
                  {t('mitmAppArtifactId')}
                </label>
                <Input id="platform-mitm-artifact" value={appArtifactId} onChange={(event) => setAppArtifactId(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-mitm-profile" className="text-xs font-medium text-muted">
                  {t('mitmProfile')}
                </label>
                <Input
                  id="platform-mitm-profile"
                  value={profile}
                  onChange={(event) => setProfile(event.target.value)}
                  placeholder={t('mitmProfileDefault')}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-mitm-url" className="text-xs font-medium text-muted">
                  {t('mitmTargetUrl')}
                </label>
                <Input id="platform-mitm-url" value={targetUrl} onChange={(event) => setTargetUrl(event.target.value)} />
              </div>
              <div className="space-y-1">
                <label htmlFor="platform-mitm-approval" className="text-xs font-medium text-muted">
                  {t('mitmApprovalId')}
                </label>
                <Input id="platform-mitm-approval" value={approvalId} onChange={(event) => setApprovalId(event.target.value)} />
              </div>
            </div>
            {startError ? (
              <p role="alert" className="text-xs text-danger">
                {startError}
              </p>
            ) : null}
            <Button type="submit" variant="secondary" size="sm" loading={starting}>
              {starting ? t('mitmStarting') : t('mitmStart')}
            </Button>
          </form>
        </CardContent>
      </Card>
    </section>
  );
}
