'use client';

import {useCallback, useEffect, useId, useState, type FormEvent} from 'react';
import {useLocale, useTranslations} from 'next-intl';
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
  Modal,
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
import SecretField from '@/components/ui/SecretField';
import {
  createNotificationChannel,
  deleteNotificationChannel,
  listNotificationChannels,
  listNotificationDeliveries,
  testNotificationChannel,
  updateNotificationChannel,
} from '@/lib/api';
import {formatDateTimeLocal, humanizeEnum, severityTone, statusTone} from '@/lib/format';
import {
  DEFAULT_NOTIFY_ON,
  NOTIFICATION_EVENTS,
  NOTIFICATION_SEVERITIES,
  channelChatIDsCount,
  formatChatIDsForForm,
  maskedTokenText,
  parseJSONStringArray,
  sanitizeErrorText,
  validateNotificationForm,
} from '@/lib/notificationsUi.mjs';
import type {NotificationFormValues} from '@/lib/notificationsUi.mjs';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {
  MaskedNotificationChannel,
  NotificationChannelCreateInput,
  NotificationDelivery,
  NotificationTestResult,
} from '@/lib/types';

const DELIVERY_LIMIT = 20;

type ModalState =
  | {mode: 'create'; channel: null}
  | {mode: 'edit'; channel: MaskedNotificationChannel}
  | null;

function emptyForm(): NotificationFormValues {
  return {
    name: '',
    bot_token: '',
    chat_ids_text: '',
    min_severity: 'low',
    notify_on: [...DEFAULT_NOTIFY_ON],
    engagement_filter_text: '',
    enabled: true,
  };
}

function formFromChannel(channel: MaskedNotificationChannel): NotificationFormValues {
  const severity = NOTIFICATION_SEVERITIES.includes(channel.min_severity)
    ? channel.min_severity
    : 'low';
  const notifyOn = parseJSONStringArray(channel.notify_on_json).filter((event) =>
    NOTIFICATION_EVENTS.includes(event),
  );
  return {
    name: channel.name ?? '',
    // Bot tokens are write-only: the edit form always starts blank.
    bot_token: '',
    chat_ids_text: formatChatIDsForForm(channel),
    min_severity: severity,
    notify_on: notifyOn,
    engagement_filter_text: parseJSONStringArray(channel.engagement_filter_json).join(', '),
    enabled: channel.enabled === true,
  };
}

function queryParam(name: string): string {
  if (typeof window === 'undefined') return '';
  try {
    return new URLSearchParams(window.location.search).get(name) ?? '';
  } catch {
    return '';
  }
}

function updateChannelQuery(channelId: string | null) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams(window.location.search);
  if (channelId) params.set('channel', channelId);
  else params.delete('channel');
  const query = params.toString();
  const next = `${window.location.pathname}${query ? `?${query}` : ''}`;
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState(null, '', next);
  }
}

export default function NotificationsClient() {
  const t = useTranslations('Notifications');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();
  const baseId = useId();

  const [channels, setChannels] = useState<MaskedNotificationChannel[]>([]);
  const [loading, setLoading] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState('');
  const [reloadTick, setReloadTick] = useState(0);

  const [selectedChannelId, setSelectedChannelId] = useState<string | null>(null);
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([]);
  const [deliveriesLoading, setDeliveriesLoading] = useState(false);
  const [deliveriesError, setDeliveriesError] = useState('');
  const [deliveriesTick, setDeliveriesTick] = useState(0);

  const [testingId, setTestingId] = useState<string | null>(null);
  const [testResults, setTestResults] = useState<Record<string, NotificationTestResult[]>>({});
  const [testErrors, setTestErrors] = useState<Record<string, string>>({});

  const [modal, setModal] = useState<ModalState>(null);
  const [form, setForm] = useState<NotificationFormValues>(emptyForm);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [formError, setFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<MaskedNotificationChannel | null>(null);
  const [deleting, setDeleting] = useState(false);

  const severityLabels: Record<string, string> = {
    info: t('severityInfo'),
    low: t('severityLow'),
    medium: t('severityMedium'),
    high: t('severityHigh'),
    critical: t('severityCritical'),
  };
  const eventLabels: Record<string, string> = {
    new_finding: t('eventNewFinding'),
    finding_verified: t('eventFindingVerified'),
    chain_created: t('eventChainCreated'),
    chain_upgraded: t('eventChainUpgraded'),
  };
  const statusLabels: Record<string, string> = {
    queued: t('statusQueued'),
    retrying: t('statusRetrying'),
    sent: t('statusSent'),
    failed: t('statusFailed'),
    skipped: t('statusSkipped'),
  };
  const severityText = (value: string) => severityLabels[value] ?? humanizeEnum(value);
  const eventText = (value: string) => eventLabels[value] ?? humanizeEnum(value);
  const statusText = (value: string) => statusLabels[value] ?? humanizeEnum(value);

  const loadChannels = useCallback(
    async (signal?: AbortSignal) => {
      if (!token) {
        setChannels([]);
        setLoaded(false);
        setLoading(false);
        setError('');
        return;
      }
      setLoading(true);
      try {
        const list = await listNotificationChannels({signal});
        if (signal?.aborted) return;
        setChannels(Array.isArray(list) ? list : []);
        setError('');
        setLoaded(true);
      } catch (err) {
        if (signal?.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setError(sanitizeErrorText(errorMessage(err)));
        setLoaded(true);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [token],
  );

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    void loadChannels(controller.signal);
    return () => controller.abort();
  }, [ready, loadChannels, reloadTick]);

  useEffect(() => {
    const sync = () => {
      const fromQuery = queryParam('channel').trim();
      setSelectedChannelId(fromQuery === '' ? null : fromQuery);
    };
    sync();
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);

  useEffect(() => {
    if (!ready || !token || !selectedChannelId) {
      setDeliveries([]);
      setDeliveriesLoading(false);
      setDeliveriesError('');
      return;
    }
    const controller = new AbortController();
    const {signal} = controller;
    setDeliveriesLoading(true);
    setDeliveriesError('');
    void listNotificationDeliveries(selectedChannelId, {limit: DELIVERY_LIMIT}, {signal})
      .then((list) => {
        if (signal.aborted) return;
        setDeliveries(Array.isArray(list) ? list.slice(0, DELIVERY_LIMIT) : []);
      })
      .catch((err) => {
        if (signal.aborted) return;
        if (err instanceof Error && err.name === 'AbortError') return;
        setDeliveriesError(sanitizeErrorText(errorMessage(err)));
      })
      .finally(() => {
        if (!signal.aborted) setDeliveriesLoading(false);
      });
    return () => controller.abort();
  }, [ready, token, selectedChannelId, deliveriesTick]);

  useEffect(() => {
    if (!loaded) return;
    if (!selectedChannelId) return;
    if (channels.some((channel) => channel.id === selectedChannelId)) return;
    setSelectedChannelId(null);
    updateChannelQuery(null);
  }, [loaded, channels, selectedChannelId]);

  function openCreate() {
    setModal({mode: 'create', channel: null});
    setForm(emptyForm());
    setFieldErrors({});
    setFormError('');
  }

  function openEdit(channel: MaskedNotificationChannel) {
    setModal({mode: 'edit', channel});
    setForm(formFromChannel(channel));
    setFieldErrors({});
    setFormError('');
  }

  function closeModal() {
    if (submitting) return;
    setModal(null);
    // Never keep a typed bot token in component state after the modal closes.
    setForm(emptyForm());
    setFieldErrors({});
    setFormError('');
  }

  function updateField<K extends keyof NotificationFormValues>(
    field: K,
    value: NotificationFormValues[K],
  ) {
    setForm((current) => ({...current, [field]: value}));
    setFieldErrors((current) => {
      if (!(field in current)) return current;
      const next = {...current};
      delete next[field];
      return next;
    });
  }

  function toggleNotifyEvent(event: string, checked: boolean) {
    setForm((current) => {
      const next = new Set(current.notify_on);
      if (checked) next.add(event);
      else next.delete(event);
      return {
        ...current,
        notify_on: NOTIFICATION_EVENTS.filter((item) => next.has(item)),
      };
    });
    setFieldErrors((current) => {
      if (!('notify_on' in current)) return current;
      const next = {...current};
      delete next.notify_on;
      return next;
    });
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!modal) return;
    const result = validateNotificationForm(form, modal.mode);
    if (!result.ok) {
      setFieldErrors(result.errors);
      return;
    }
    setSubmitting(true);
    setFormError('');
    try {
      if (modal.mode === 'create') {
        const payload = result.payload as NotificationChannelCreateInput;
        await createNotificationChannel({...payload, bot_token: payload.bot_token ?? ''});
        setModal(null);
        setForm(emptyForm());
        toast({title: t('created'), tone: 'success'});
      } else {
        await updateNotificationChannel(modal.channel.id, result.payload);
        setModal(null);
        setForm(emptyForm());
        toast({title: t('saved'), tone: 'success'});
      }
      await loadChannels();
    } catch (err) {
      const message = sanitizeErrorText(errorMessage(err));
      setFormError(message);
      toast({title: t('saveError'), description: message, tone: 'danger'});
    } finally {
      setSubmitting(false);
    }
  }

  async function handleTest(channel: MaskedNotificationChannel) {
    setTestingId(channel.id);
    setTestErrors((current) => {
      const next = {...current};
      delete next[channel.id];
      return next;
    });
    try {
      const response = await testNotificationChannel(channel.id);
      const results = Array.isArray(response?.results)
        ? response.results.map((item) => ({
            chat_id: String(item.chat_id),
            ok: item.ok === true,
            error: sanitizeErrorText(item.error ?? ''),
          }))
        : [];
      setTestResults((current) => ({...current, [channel.id]: results}));
      const allOk = results.length > 0 && results.every((item) => item.ok);
      toast({
        title: allOk ? t('testOk') : t('testPartial'),
        tone: allOk ? 'success' : 'warning',
      });
    } catch (err) {
      const message = sanitizeErrorText(errorMessage(err));
      setTestErrors((current) => ({...current, [channel.id]: message}));
      toast({title: t('testError'), description: message, tone: 'danger'});
    } finally {
      setTestingId((current) => (current === channel.id ? null : current));
    }
  }

  async function confirmDelete() {
    if (!deleteTarget) return;
    const id = deleteTarget.id;
    setDeleting(true);
    try {
      await deleteNotificationChannel(id);
      setDeleteTarget(null);
      if (selectedChannelId === id) {
        setSelectedChannelId(null);
        updateChannelQuery(null);
      }
      toast({title: t('deleted'), tone: 'success'});
      await loadChannels();
    } catch (err) {
      const message = sanitizeErrorText(errorMessage(err));
      toast({title: t('deleteError'), description: message, tone: 'danger'});
    } finally {
      setDeleting(false);
    }
  }

  function selectChannel(channelId: string | null) {
    setSelectedChannelId(channelId);
    updateChannelQuery(channelId);
    if (channelId) setDeliveriesTick((value) => value + 1);
  }

  function fieldError(field: string) {
    const key = fieldErrors[field];
    if (!key) return null;
    return (
      <p id={`${baseId}-${field}-error`} role="alert" className="text-xs text-danger">
        {t(key)}
      </p>
    );
  }

  const selectedChannel =
    selectedChannelId === null
      ? null
      : channels.find((channel) => channel.id === selectedChannelId) ?? null;

  if (!ready) {
    return (
      <div className="space-y-4" data-testid="notifications-settings" aria-busy="true">
        <p role="status" className="sr-only">
          {t('loading')}
        </p>
        <Skeleton className="h-20" />
        <Skeleton className="h-40" />
      </div>
    );
  }

  if (!token) {
    return (
      <div className="space-y-4" data-testid="notifications-settings">
        <Header />
        <ApiUnavailable />
      </div>
    );
  }

  function Header() {
    return (
      <header className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="space-y-1">
          <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
          <p className="text-sm text-muted">{t('subtitle')}</p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            loading={loading}
            onClick={() => setReloadTick((value) => value + 1)}
          >
            {t('refresh')}
          </Button>
          <Button size="sm" onClick={openCreate}>
            {t('addChannel')}
          </Button>
        </div>
      </header>
    );
  }

  const formId = `${baseId}-form`;
  const editing = modal?.mode === 'edit';
  const formTitle = editing ? t('editTitle') : t('createTitle');
  const tokenPlaceholder = editing ? t('tokenPlaceholderEdit') : t('tokenPlaceholderCreate');
  const tokenHint = editing ? t('tokenHintEdit') : t('tokenHintCreate');

  return (
    <div className="space-y-6" data-testid="notifications-settings">
      <Header />

      <div className="rounded-none border border-border bg-surface p-3 text-xs">
        <div className="font-semibold text-text">{t('securityTitle')}</div>
        <p className="mt-1 text-muted">{t('securityNotice')}</p>
        <div
          data-testid="notification-redaction-preview"
          className="mt-2 rounded-none border border-border bg-surface-2/50 px-2 py-1.5 text-muted"
        >
          {t('redactionPreviewLabel')}:{' '}
          <code className="break-all font-mono text-text" data-testid="notification-redaction-example">
            {sanitizeErrorText('bot123456:ABCDEFGHIJKLMNOPQRSTUV token')}
          </code>
        </div>
      </div>

      {error && channels.length === 0 ? (
        <ErrorState
          title={t('loadErrorTitle')}
          message={error}
          onRetry={() => setReloadTick((value) => value + 1)}
          retryLabel={t('retry')}
        />
      ) : loading && !loaded ? (
        <div className="space-y-3" aria-busy="true">
          <p role="status" className="sr-only">
            {t('loading')}
          </p>
          <Skeleton className="h-28" />
          <Skeleton className="h-28" />
        </div>
      ) : channels.length === 0 ? (
        <EmptyState
          title={t('channelsEmptyTitle')}
          description={t('channelsEmptyDescription')}
          action={
            <Button size="sm" onClick={openCreate}>
              {t('addChannel')}
            </Button>
          }
        />
      ) : (
        <div className="space-y-4">
          {error ? (
            <p role="alert" className="text-xs text-danger">
              {error}
            </p>
          ) : null}
          <Card>
            <CardHeader>
              <CardTitle as="h3">{t('channelsTitle')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {channels.map((channel) => {
                const isSelected = selectedChannelId === channel.id;
                const results = testResults[channel.id] ?? [];
                const testError = testErrors[channel.id] ?? '';
                const testing = testingId === channel.id;
                return (
                  <article
                    key={channel.id}
                    data-testid="notification-channel-card"
                    data-channel-id={channel.id}
                    className="space-y-3 rounded-none border border-border bg-surface p-4 shadow-none"
                  >
                    <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="break-words text-base font-semibold text-text">
                            {channel.name || '—'}
                          </h3>
                          <Badge tone={channel.enabled ? 'success' : 'neutral'}>
                            {channel.enabled ? t('enabled') : t('disabled')}
                          </Badge>
                          <Badge tone={severityTone(channel.min_severity)}>
                            {t('minSeverity')}: {severityText(channel.min_severity)}
                          </Badge>
                          <Badge tone="neutral">
                            {t('chatIDsCount', {
                              count: String(channelChatIDsCount(channel)),
                            })}
                          </Badge>
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted">
                          <span>{t('tokenLabel')}:</span>
                          <span data-testid="notification-token-masked">
                            <SecretField
                              state={channel.token_set ? 'set' : 'unset'}
                              masked={maskedTokenText(channel)}
                              hideLabel
                            />
                          </span>
                        </div>
                        <p className="text-xs text-muted">
                          {t('updatedAt')}: {formatDateTimeLocal(channel.updated_at, locale)}
                        </p>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid="notification-edit-button"
                          onClick={() => openEdit(channel)}
                        >
                          {t('edit')}
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          loading={testing}
                          disabled={testing}
                          data-testid="notification-test-button"
                          onClick={() => void handleTest(channel)}
                        >
                          {testing ? t('testing') : t('test')}
                        </Button>
                        <Button
                          variant="danger"
                          size="sm"
                          data-testid="notification-delete-button"
                          onClick={() => setDeleteTarget(channel)}
                        >
                          {t('delete')}
                        </Button>
                      </div>
                    </div>

                    {results.length > 0 || testError ? (
                      <div
                        data-testid="notification-test-results"
                        className="space-y-2 rounded-none border border-border bg-surface-2/50 p-3 text-xs"
                      >
                        <div className="font-medium text-text">{t('testResultsTitle')}</div>
                        {testError ? (
                          <p role="alert" className="text-danger">
                            {testError}
                          </p>
                        ) : (
                          <ul className="space-y-1">
                            {results.map((result, index) => (
                              <li
                                key={`${channel.id}-${result.chat_id}-${index}`}
                                className="flex flex-wrap items-center gap-2"
                              >
                                <span className="font-mono text-text">
                                  {t('chatLabel', {chatId: result.chat_id})}
                                </span>
                                <Badge tone={result.ok ? 'success' : 'danger'}>
                                  {result.ok ? t('testResultOk') : t('testResultFailed')}
                                </Badge>
                                {result.error ? (
                                  <span className="min-w-0 break-words text-danger">
                                    {result.error}
                                  </span>
                                ) : null}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ) : null}

                    <div>
                      <Button
                        variant="ghost"
                        size="sm"
                        data-testid="notification-view-deliveries"
                        onClick={() => selectChannel(isSelected ? null : channel.id)}
                      >
                        {isSelected ? t('hideDeliveries') : t('viewDeliveries')}
                      </Button>
                    </div>
                  </article>
                );
              })}
            </CardContent>
          </Card>
        </div>
      )}

      <Card data-testid="notification-deliveries">
        <CardHeader>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
            <div className="space-y-1">
              <CardTitle as="h3">{t('deliveriesTitle')}</CardTitle>
              {selectedChannel ? (
                <p className="text-xs text-muted">
                  {t('deliveriesChannel', {name: selectedChannel.name})}
                </p>
              ) : null}
              <p className="text-xs text-muted">
                {t('deliveriesHint', {count: String(DELIVERY_LIMIT)})}
              </p>
            </div>
            <Button
              variant="secondary"
              size="sm"
              loading={deliveriesLoading}
              disabled={!selectedChannelId || deliveriesLoading}
              onClick={() => setDeliveriesTick((value) => value + 1)}
            >
              {t('deliveriesRefresh')}
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted">{t('deliveriesLimit', {limit: String(DELIVERY_LIMIT)})}</p>
          {!selectedChannelId ? (
            <p className="text-sm text-muted">{t('selectChannelForDeliveries')}</p>
          ) : deliveriesError ? (
            <ErrorState
              title={t('deliveriesErrorTitle')}
              message={deliveriesError}
              onRetry={() => setDeliveriesTick((value) => value + 1)}
              retryLabel={t('retry')}
            />
          ) : deliveriesLoading ? (
            <div className="space-y-2" aria-busy="true">
              <p role="status" className="sr-only">
                {t('deliveriesLoading')}
              </p>
              <Skeleton className="h-16" />
              <Skeleton className="h-16" />
            </div>
          ) : deliveries.length === 0 ? (
            <EmptyState title={t('deliveriesEmpty')} className="py-6" />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('colStatus')}</TableHead>
                  <TableHead>{t('colEvent')}</TableHead>
                  <TableHead>{t('colTarget')}</TableHead>
                  <TableHead>{t('colChat')}</TableHead>
                  <TableHead>{t('colAttempts')}</TableHead>
                  <TableHead>{t('colError')}</TableHead>
                  <TableHead>{t('colUpdated')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {deliveries.map((delivery) => {
                  const safeError = sanitizeErrorText(delivery.last_error);
                  const targetParts = [delivery.finding_id, delivery.chain_id].filter(
                    (item) => typeof item === 'string' && item.trim() !== '',
                  );
                  return (
                    <TableRow
                      key={delivery.id}
                      data-testid="notification-delivery-row"
                    >
                      <TableCell>
                        <Badge tone={statusTone(delivery.status)}>
                          {statusText(delivery.status)}
                        </Badge>
                      </TableCell>
                      <TableCell>{eventText(delivery.event_kind)}</TableCell>
                      <TableCell className="break-all font-mono text-xs">
                        {targetParts.length > 0 ? targetParts.join(' / ') : t('noTarget')}
                      </TableCell>
                      <TableCell className="break-all font-mono text-xs">
                        {delivery.chat_id || '—'}
                      </TableCell>
                      <TableCell className="tabular-nums">{delivery.attempts}</TableCell>
                      <TableCell className="max-w-xs break-words text-xs">
                        {safeError || '—'}
                      </TableCell>
                      <TableCell className="text-xs text-muted">
                        {formatDateTimeLocal(delivery.updated_at, locale)}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      <Modal
        open={modal !== null}
        onClose={closeModal}
        title={formTitle}
        closeLabel={t('close')}
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={closeModal} disabled={submitting}>
              {t('cancel')}
            </Button>
            <Button type="submit" form={formId} loading={submitting}>
              {submitting
                ? t('saving')
                : editing
                  ? t('save')
                  : t('create')}
            </Button>
          </>
        }
      >
        <form
          id={formId}
          data-testid="notification-channel-form"
          onSubmit={handleSubmit}
          noValidate
          className="space-y-3"
        >
          {formError ? (
            <div
              role="alert"
              className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
            >
              {formError}
            </div>
          ) : null}

          <div className="space-y-1">
            <label htmlFor={`${baseId}-name`} className="text-xs font-medium text-muted">
              {t('name')}
            </label>
            <Input
              id={`${baseId}-name`}
              value={form.name}
              onChange={(event) => updateField('name', event.target.value)}
              aria-invalid={fieldErrors.name ? true : undefined}
              aria-describedby={fieldErrors.name ? `${baseId}-name-error` : undefined}
            />
            {fieldError('name')}
          </div>

          <div className="space-y-1">
            <label htmlFor={`${baseId}-token`} className="text-xs font-medium text-muted">
              {t('tokenLabel')}
            </label>
            <Input
              id={`${baseId}-token`}
              type="password"
              autoComplete="off"
              spellCheck={false}
              value={form.bot_token}
              onChange={(event) => updateField('bot_token', event.target.value)}
              placeholder={tokenPlaceholder}
              aria-invalid={fieldErrors.bot_token ? true : undefined}
              aria-describedby={`${baseId}-token-hint${fieldErrors.bot_token ? ` ${baseId}-bot_token-error` : ''}`}
            />
            <p id={`${baseId}-token-hint`} className="text-xs text-muted">
              {tokenHint}
            </p>
            {editing ? (
              <SecretField
                state="set"
                masked="****"
                testId="notification-form-token-state"
              />
            ) : null}
            {fieldError('bot_token')}
          </div>

          <div className="space-y-1">
            <label htmlFor={`${baseId}-chat-ids`} className="text-xs font-medium text-muted">
              {t('chatIDs')}
            </label>
            <Textarea
              id={`${baseId}-chat-ids`}
              value={form.chat_ids_text}
              onChange={(event) => updateField('chat_ids_text', event.target.value)}
              placeholder={t('chatIDsPlaceholder')}
              rows={2}
              aria-invalid={fieldErrors.chat_ids ? true : undefined}
              aria-describedby={`${baseId}-chat-ids-hint${fieldErrors.chat_ids ? ` ${baseId}-chat_ids-error` : ''}`}
            />
            <p id={`${baseId}-chat-ids-hint`} className="text-xs text-muted">
              {t('chatIDsHint')}
            </p>
            {fieldError('chat_ids')}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor={`${baseId}-min-severity`} className="text-xs font-medium text-muted">
                {t('minSeverity')}
              </label>
              <Select
                id={`${baseId}-min-severity`}
                value={form.min_severity}
                onChange={(event) => updateField('min_severity', event.target.value)}
                aria-invalid={fieldErrors.min_severity ? true : undefined}
                aria-describedby={
                  fieldErrors.min_severity ? `${baseId}-min_severity-error` : undefined
                }
              >
                {NOTIFICATION_SEVERITIES.map((severity) => (
                  <option key={severity} value={severity}>
                    {severityText(severity)}
                  </option>
                ))}
              </Select>
              {fieldError('min_severity')}
            </div>

            <div className="space-y-1">
              <label
                htmlFor={`${baseId}-engagement-filter`}
                className="text-xs font-medium text-muted"
              >
                {t('engagementFilter')}
              </label>
              <Textarea
                id={`${baseId}-engagement-filter`}
                value={form.engagement_filter_text}
                onChange={(event) => updateField('engagement_filter_text', event.target.value)}
                rows={2}
                aria-invalid={fieldErrors.engagement_filter ? true : undefined}
                aria-describedby={`${baseId}-engagement-hint${fieldErrors.engagement_filter ? ` ${baseId}-engagement_filter-error` : ''}`}
              />
              <p id={`${baseId}-engagement-hint`} className="text-xs text-muted">
                {t('engagementFilterHint')}
              </p>
              {fieldError('engagement_filter')}
            </div>
          </div>

          <fieldset className="space-y-2 rounded-none border border-border p-3">
            <legend className="px-1 text-xs font-medium text-muted">{t('notifyOn')}</legend>
            <p className="text-xs text-muted">{t('notifyOnHint')}</p>
            <div className="grid gap-2 sm:grid-cols-2">
              {NOTIFICATION_EVENTS.map((eventKind) => (
                <label
                  key={eventKind}
                  htmlFor={`${baseId}-notify-${eventKind}`}
                  className="flex items-center gap-2 text-xs text-text"
                >
                  <input
                    id={`${baseId}-notify-${eventKind}`}
                    type="checkbox"
                    className="h-4 w-4 rounded-none border border-border accent-[var(--primary)]"
                    checked={form.notify_on.includes(eventKind)}
                    onChange={(event) => toggleNotifyEvent(eventKind, event.target.checked)}
                  />
                  {eventText(eventKind)}
                </label>
              ))}
            </div>
            {fieldError('notify_on')}
          </fieldset>

          <label
            htmlFor={`${baseId}-enabled`}
            className="flex items-center gap-2 text-xs text-text"
          >
            <input
              id={`${baseId}-enabled`}
              type="checkbox"
              className="h-4 w-4 rounded-none border border-border accent-[var(--primary)]"
              checked={form.enabled}
              onChange={(event) => updateField('enabled', event.target.checked)}
            />
            {t('enabledToggle')}
          </label>
          <p className="text-xs text-muted">{t('enabledHint')}</p>
        </form>
      </Modal>

      <ConfirmDialog
        open={deleteTarget !== null}
        title={t('confirmDeleteTitle')}
        description={t('confirmDeleteDescription')}
        confirmLabel={deleting ? t('deleting') : t('confirmDelete')}
        cancelLabel={t('cancel')}
        loading={deleting}
        onCancel={() => {
          if (!deleting) setDeleteTarget(null);
        }}
        onConfirm={() => {
          void confirmDelete();
        }}
      />
    </div>
  );
}
