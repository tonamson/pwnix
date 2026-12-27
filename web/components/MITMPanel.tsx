'use client';

import {useCallback, useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {
  Badge,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Skeleton,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui';
import {listMITMSessionsForEngagement} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {statusLabelKey} from '@/lib/v4Platform.mjs';
import type {MITMSession} from '@/lib/types';

type MITMPanelProps = {
  engagementId: string;
};

export default function MITMPanel({engagementId}: MITMPanelProps) {
  const t = useTranslations('PlatformLabs');
  const tPlatforms = useTranslations('Platforms');
  const locale = useLocale();
  const {token, ready} = useToken();

  const [sessions, setSessions] = useState<MITMSession[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [tick, setTick] = useState(0);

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

  if (!ready) {
    return (
      <div className="space-y-3" aria-busy="true">
        <p role="status" className="sr-only">{t('loading')}</p>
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
        <p className="rounded-none border border-border bg-surface-2/40 p-2 text-xs text-muted">
          {t('mitmUnavailable')}
        </p>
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
              <p role="status" className="sr-only">{t('loading')}</p>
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
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sessions.map((session) => (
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
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </>
          )}
        </CardContent>
      </Card>
    </section>
  );
}
