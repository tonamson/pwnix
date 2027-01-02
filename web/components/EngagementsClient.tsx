'use client';

import {useCallback, useEffect, useRef, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';
import {Link, useRouter} from '@/i18n/navigation';
import {
  activateEngagement,
  archiveEngagement,
  createEngagement,
  createScopeRule,
  deleteEngagement,
  listEngagementPage,
  updateEngagement,
} from '@/lib/api';
import {apiPaths} from '@/lib/apiPaths.mjs';
import {formatDateTimeLocal, humanizeEnum, statusTone} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import {useLiveRefetch} from '@/lib/useLiveRefetch';
import type {Engagement} from '@/lib/types';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  Input,
  Pagination,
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
import {useUiMode} from '@/components/use-ui-mode';
import SeverityStats, {type SeverityPick} from '@/components/SeverityStats';
import EngagementFormModal from '@/components/EngagementFormModal';

function readIdFromLocation(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    const id = new URLSearchParams(window.location.search).get('id');
    return id && id.trim() !== '' ? id : null;
  } catch {
    return null;
  }
}

// scopeTypeFor picks the scope-rule type for a seeded blackbox target.
function scopeTypeFor(target: string): string {
  const v = target.trim();
  if (/^https?:\/\//i.test(v)) return 'url';
  if (/\/\d{1,3}$/.test(v) && /^\d{1,3}(\.\d{1,3}){3}\/\d{1,3}$/.test(v)) return 'cidr';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return 'ip';
  return 'domain';
}

const PAGE_SIZE = 50;

// ponytail: partial live: first N rows; add a list-wide SSE signal when the
// backend exposes one. One stream per engagement, and browsers allow about 6
// HTTP/1.1 connections per origin.
const LIVE_ROWS = 3;

const SEVERITY_BUCKETS = [
  ['c', 'text-danger'],
  ['h', 'text-danger'],
  ['m', 'text-warning'],
  ['l', 'text-text'],
] as const;

function LiveSignal({id, onSignal}: {id: string; onSignal: () => void}) {
  useLiveRefetch(apiPaths.campaignEvents(id), onSignal);
  return null;
}

export default function EngagementsClient() {
  const t = useTranslations('Engagements');
  const [mode] = useUiMode();
  const locale = useLocale();
  const router = useRouter();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [severityPick, setSeverityPick] = useState<SeverityPick>(null);

  // ponytail: the workflow page (`/?engagement_id=...`) is the single project
  // surface. When this route carries an `?id=...` (e.g. row click from the
  // list), redirect there instead of rendering a second detail UI that drifts
  // from the workflow layout.
  useEffect(() => {
    if (selectedId) {
      router.replace({pathname: '/', query: {engagement_id: selectedId}});
    }
  }, [selectedId, router]);
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  // Live refetches carry no abort signal, so only the latest request may apply.
  const requestRef = useRef(0);

  const [createOpen, setCreateOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState('');

  const [editTarget, setEditTarget] = useState<Engagement | null>(null);
  const [savingEdit, setSavingEdit] = useState(false);
  const [editError, setEditError] = useState('');

  const [deleteTarget, setDeleteTarget] = useState<Engagement | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [rowBusy, setRowBusy] = useState<{id: string; action: 'activate' | 'archive'} | null>(null);

  useEffect(() => {
    const sync = () => setSelectedId(readIdFromLocation());
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);

  useEffect(() => {
    const next = search.trim();
    if (next === query) return;
    const timer = setTimeout(() => {
      setQuery(next);
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [search, query]);

  function navigateId(nextId: string | null) {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      if (nextId) params.set('id', nextId);
      else params.delete('id');
      const query = params.toString();
      const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
      window.history.replaceState(null, '', next);
    }
    setSelectedId(nextId);
  }

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setEngagements([]);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      const request = ++requestRef.current;
      try {
        const result = await listEngagementPage(
          {q: query, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE},
          {signal},
        );
        if (signal?.aborted || request !== requestRef.current) return;
        // The page emptied out (last row deleted): step back to the last page.
        if (result.data.length === 0 && result.total > 0 && page > 1) {
          setPage(Math.ceil(result.total / PAGE_SIZE));
          return;
        }
        setEngagements(result.data);
        setTotal(result.total);
        setError('');
      } catch (err) {
        if (signal?.aborted || request !== requestRef.current) return;
        setError(errorMessage(err));
      } finally {
        if (!signal?.aborted && request === requestRef.current) setLoading(false);
      }
    },
    [token, query, page],
  );

  // Mutations await before reloading, and the page or search may change in the
  // meantime, so they must reload through the latest loadList, not a captured one.
  const loadListRef = useRef(loadList);
  loadListRef.current = loadList;
  const reload = () => loadListRef.current();

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadList(controller.signal);
    return () => controller.abort();
  }, [ready, loadList, retryTick]);

  const statusLabels: Record<string, string> = {
    draft: t('statusDraft'),
    active: t('statusActive'),
    archived: t('statusArchived'),
  };
  const statusText = (status: string) => statusLabels[status] ?? humanizeEnum(status);

  function boundaryText(value: string): string {
    if (!value || value.startsWith('0001-01-01')) return t('unbounded');
    return formatDateTimeLocal(value, locale);
  }

  function openDetail(event: React.MouseEvent<HTMLAnchorElement>, id: string) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    event.preventDefault();
    navigateId(id);
  }

  async function handleCreate(
    input: Parameters<typeof createEngagement>[0],
    scopeTarget?: string,
  ) {
    setCreating(true);
    setCreateError('');
    try {
      const created = await createEngagement(input);
      // Blackbox target: seed the first scope rule so the operator does not have
      // to re-enter it. Best-effort — a bad target must not lose the engagement.
      const target = scopeTarget?.trim();
      if (target) {
        try {
          await createScopeRule(created.id, {type: scopeTypeFor(target), value: target});
        } catch (scopeErr) {
          toast({title: t('scopeSeedFailed'), description: errorMessage(scopeErr), tone: 'warning'});
        }
      }
      setCreateOpen(false);
      toast({title: t('created'), tone: 'success'});
      await reload();
      navigateId(created.id);
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleEdit(input: Parameters<typeof updateEngagement>[1]) {
    if (!editTarget) return;
    setSavingEdit(true);
    setEditError('');
    try {
      await updateEngagement(editTarget.id, input);
      setEditTarget(null);
      toast({title: t('saved'), tone: 'success'});
      await reload();
    } catch (err) {
      setEditError(errorMessage(err));
    } finally {
      setSavingEdit(false);
    }
  }

  async function transition(id: string, action: 'activate' | 'archive') {
    setRowBusy({id, action});
    try {
      if (action === 'activate') await activateEngagement(id);
      else await archiveEngagement(id);
      toast({title: t(action === 'activate' ? 'activated' : 'archived'), tone: 'success'});
      await reload();
    } catch (err) {
      toast({title: t('actionError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setRowBusy(null);
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await deleteEngagement(deleteTarget.id);
      setDeleteTarget(null);
      toast({title: t('deleted'), tone: 'success'});
      await reload();
    } catch (err) {
      setDeleteTarget(null);
      toast({title: t('deleteError'), description: errorMessage(err), tone: 'danger'});
    } finally {
      setDeleting(false);
    }
  }

  // ponytail: render nothing here — the effect above redirects to `/` so the
  // workflow page is the single project surface.
  if (selectedId) return null;

  const header = (
    <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-text">
          {mode === 'advanced' ? t('title') : t('simpleTitle')}
        </h1>
        <p className="text-sm text-muted">
          {mode === 'advanced' ? t('subtitle') : t('simpleSubtitle')}
        </p>
      </div>
      <div className="shrink-0">
        <Button
          onClick={() => {
            setCreateError('');
            setCreateOpen(true);
          }}
          disabled={!token}
        >
          {mode === 'advanced' ? t('newEngagement') : t('simpleNewEngagement')}
        </Button>
      </div>
    </header>
  );

  if (!ready) {
    return (
      <div className="space-y-6" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        {header}
        <Skeleton className="h-8 w-48" />
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-6">
        {header}
        <ApiUnavailable />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {header}

      {engagements
        .filter((engagement) => engagement.status === 'active')
        .slice(0, LIVE_ROWS)
        .map((engagement) => (
          <LiveSignal
            key={engagement.id}
            id={engagement.id}
            onSignal={() => {
              void reload();
            }}
          />
        ))}

      <Input
        type="search"
        value={search}
        onChange={(event) => setSearch(event.target.value)}
        placeholder={t('searchPlaceholder')}
        aria-label={t('searchPlaceholder')}
        className="max-w-sm"
      />

      {error ? (
        <ErrorState
          title={t('loadError')}
          message={error}
          onRetry={() => setRetryTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : loading && engagements.length === 0 ? (
        <div className="space-y-3" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-12" />
          <Skeleton className="h-16" />
          <Skeleton className="h-16" />
        </div>
      ) : engagements.length === 0 && query ? (
        <EmptyState title={t('noMatches')} />
      ) : engagements.length === 0 ? (
        <EmptyState
          title={t('empty')}
          action={
            <Button
              onClick={() => {
                setCreateError('');
                setCreateOpen(true);
              }}
            >
              {mode === 'advanced' ? t('newEngagement') : t('simpleNewEngagement')}
            </Button>
          }
        />
      ) : (
        <>
        <SeverityStats engagements={engagements} pick={severityPick} onPick={setSeverityPick} />
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-text">
                {mode === 'advanced' ? t('listTitle') : t('simpleTitle')}
              </h2>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setRetryTick((value) => value + 1)}
                disabled={loading}
              >
                {t('refresh')}
              </Button>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('name')}</TableHead>
                  <TableHead>{t('target')}</TableHead>
                  <TableHead>{t('client')}</TableHead>
                  <TableHead>{t('status')}</TableHead>
                  <TableHead>{t('activeFindings')}</TableHead>
                  <TableHead>{t('authorizationWindow')}</TableHead>
                  <TableHead>
                    <span className="sr-only">{t('actions')}</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {engagements.map((engagement) => {
                  const busy = rowBusy !== null;
                  return (
                    <TableRow key={engagement.id}>
                      <TableCell className="min-w-[11rem]">
                        <Link
                          href={{pathname: '/engagements', query: {id: engagement.id}}}
                          onClick={(event) => openDetail(event, engagement.id)}
                          className="break-words font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                        >
                          {engagement.name}
                        </Link>
                        {mode === 'advanced' ? (
                          <div className="mt-0.5 break-all font-mono text-xs text-muted">
                            {engagement.id}
                          </div>
                        ) : null}
                      </TableCell>
                      <TableCell className="max-w-[14rem] break-all font-mono text-xs">
                        {engagement.target || <span className="text-muted">{t('noTarget')}</span>}
                      </TableCell>
                      <TableCell className="max-w-[12rem] break-words">{engagement.client || '—'}</TableCell>
                      <TableCell>
                        <Badge tone={statusTone(engagement.status)}>
                          {statusText(engagement.status)}
                        </Badge>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs tabular-nums">
                        {engagement.active_severity ? (
                          <div className="flex gap-2">
                            {SEVERITY_BUCKETS.map(([bucket, tone]) => {
                              const count = engagement.active_severity![bucket];
                              return (
                                <button
                                  key={bucket}
                                  type="button"
                                  disabled={count === 0}
                                  onClick={() => setSeverityPick({bucket, engagementId: engagement.id})}
                                  className={count > 0 ? `font-semibold hover:underline ${tone}` : 'text-muted'}
                                >
                                  {bucket.toUpperCase()}
                                  {count}
                                </button>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="text-muted">{t('severityUnknown')}</span>
                        )}
                      </TableCell>
                      <TableCell className="min-w-[13rem] text-xs text-muted">
                        <div>
                          {t('validFromLabel')}: {boundaryText(engagement.valid_from)}
                        </div>
                        <div>
                          {t('validToLabel')}: {boundaryText(engagement.valid_to)}
                        </div>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center justify-end gap-1.5">
                          <Link
                            href={{pathname: '/engagements', query: {id: engagement.id}}}
                            onClick={(event) => openDetail(event, engagement.id)}
                            className="inline-flex h-8 items-center justify-center rounded-none border border-border bg-surface-2 px-3 text-xs font-medium text-text transition-colors hover:bg-surface-2/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                          >
                            {t('open')}
                          </Link>
                          <Button
                            variant="ghost"
                            size="sm"
                            onClick={() => {
                              setEditError('');
                              setEditTarget(engagement);
                            }}
                            disabled={busy}
                          >
                            {t('edit')}
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={rowBusy?.id === engagement.id && rowBusy.action === 'activate'}
                            disabled={engagement.status === 'active' || busy}
                            onClick={() => {
                              void transition(engagement.id, 'activate');
                            }}
                          >
                            {t('activate')}
                          </Button>
                          <Button
                            variant="secondary"
                            size="sm"
                            loading={rowBusy?.id === engagement.id && rowBusy.action === 'archive'}
                            disabled={engagement.status === 'archived' || busy}
                            onClick={() => {
                              void transition(engagement.id, 'archive');
                            }}
                          >
                            {t('archive')}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-danger hover:bg-danger/10"
                            disabled={busy}
                            onClick={() => setDeleteTarget(engagement)}
                          >
                            {t('delete')}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
            {total > PAGE_SIZE ? (
              <Pagination
                className="mt-4"
                page={page}
                pageSize={PAGE_SIZE}
                total={total}
                onPageChange={setPage}
                disabled={loading}
              />
            ) : null}
          </CardContent>
        </Card>
        </>
      )}

      <EngagementFormModal
        open={createOpen}
        mode="create"
        submitting={creating}
        serverError={createError}
        onClose={() => {
          if (creating) return;
          setCreateOpen(false);
          setCreateError('');
        }}
        onSubmit={(input, scopeTarget) => {
          void handleCreate(input, scopeTarget);
        }}
      />

      <EngagementFormModal
        open={editTarget !== null}
        mode="edit"
        initial={editTarget}
        submitting={savingEdit}
        serverError={editError}
        onClose={() => {
          if (savingEdit) return;
          setEditTarget(null);
          setEditError('');
        }}
        onSubmit={(input) => {
          void handleEdit(input);
        }}
      />

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('deleteConfirmTitle')}
        description={t('confirmDelete')}
        confirmLabel={t('delete')}
        cancelLabel={t('cancel')}
        loading={deleting}
        onConfirm={() => {
          void confirmDelete();
        }}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
