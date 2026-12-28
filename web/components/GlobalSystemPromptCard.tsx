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
  ErrorState,
  Skeleton,
  Textarea,
  useToast,
} from '@/components/ui';
import {
  getLLMPromptSettings,
  resetLLMPromptSettings,
  updateLLMPromptSettings,
} from '@/lib/api';
import {formatNumber} from '@/lib/format';
import {errorMessage} from '@/lib/run';
import {useToken} from '@/lib/token';
import type {LLMPromptSettings} from '@/lib/types';

function isLLMPromptSettings(value: unknown): value is LLMPromptSettings {
  if (typeof value !== 'object' || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.suffix === 'string' &&
    typeof v.default_suffix === 'string' &&
    typeof v.is_custom === 'boolean' &&
    typeof v.max_bytes === 'number' &&
    Number.isFinite(v.max_bytes) &&
    v.max_bytes > 0
  );
}

export default function GlobalSystemPromptCard() {
  const t = useTranslations('SettingsGeneral');
  const locale = useLocale();
  const {toast} = useToast();
  const {token, ready} = useToken();

  const [settings, setSettings] = useState<LLMPromptSettings | null>(null);
  const [draft, setDraft] = useState('');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [retryTick, setRetryTick] = useState(0);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [saveError, setSaveError] = useState('');

  useEffect(() => {
    if (!ready || !token) return;
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setLoadError('');
    void getLLMPromptSettings({signal: controller.signal})
      .then((next) => {
        if (!active || controller.signal.aborted) return;
        if (!isLLMPromptSettings(next)) {
          setSettings(null);
          setLoadError(t('globalPromptInvalidResponse'));
          return;
        }
        setSettings(next);
        setDraft(next.suffix);
        setSaveError('');
      })
      .catch((err: unknown) => {
        if (!active || controller.signal.aborted) return;
        const name = typeof err === 'object' && err !== null ? (err as {name?: unknown}).name : '';
        if (name === 'AbortError') return;
        setSettings(null);
        setLoadError(errorMessage(err));
      })
      .finally(() => {
        if (active && !controller.signal.aborted) setLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [ready, token, retryTick, t]);

  const byteCount = new TextEncoder().encode(draft).length;
  const overLimit = settings !== null && byteCount > settings.max_bytes;
  const dirty = settings !== null && draft !== settings.suffix;
  const custom = settings?.is_custom ?? false;
  const actionsDisabled = saving || resetting;

  async function savePrompt() {
    if (!settings) return;
    if (overLimit) {
      setSaveError(t('globalPromptTooLarge', {max: formatNumber(settings.max_bytes, locale)}));
      return;
    }
    setSaving(true);
    setSaveError('');
    try {
      const saved = await updateLLMPromptSettings(draft);
      if (!isLLMPromptSettings(saved)) {
        setSaveError(t('globalPromptInvalidResponse'));
        return;
      }
      setSettings(saved);
      setDraft(saved.suffix);
      toast({title: t('globalPromptSaved'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSaveError(message);
      toast({title: t('globalPromptSaveError'), description: message, tone: 'danger'});
    } finally {
      setSaving(false);
    }
  }

  async function resetPrompt() {
    setResetting(true);
    setSaveError('');
    try {
      const reset = await resetLLMPromptSettings();
      if (!isLLMPromptSettings(reset)) {
        setSaveError(t('globalPromptInvalidResponse'));
        return;
      }
      setSettings(reset);
      setDraft(reset.suffix);
      toast({title: t('globalPromptResetDone'), tone: 'success'});
    } catch (err) {
      const message = errorMessage(err);
      setSaveError(message);
      toast({title: t('globalPromptResetError'), description: message, tone: 'danger'});
    } finally {
      setResetting(false);
    }
  }

  return (
    <Card data-testid="settings-global-system-prompt">
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1">
            <CardTitle as="h3">{t('globalPromptTitle')}</CardTitle>
            <p className="text-xs text-muted">{t('globalPromptDescription')}</p>
          </div>
          {settings ? (
            <Badge tone={custom ? 'info' : 'neutral'}>
              {custom ? t('globalPromptCustomBadge') : t('globalPromptDefaultBadge')}
            </Badge>
          ) : null}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {!ready || (loading && !settings) ? (
          <div className="space-y-2" aria-busy="true">
            <Skeleton className="h-4 w-40" />
            <Skeleton className="h-40 w-full" />
            <p role="status" className="sr-only">
              {t('loading')}
            </p>
          </div>
        ) : loadError ? (
          <ErrorState
            title={t('globalPromptLoadErrorTitle')}
            message={loadError}
            onRetry={() => setRetryTick((value) => value + 1)}
            retryLabel={t('refresh')}
          />
        ) : settings ? (
          <>
            <p className="text-xs text-muted">
              {custom ? t('globalPromptCustomHint') : t('globalPromptDefaultHint')}
            </p>
            <div className="space-y-1">
              <label
                htmlFor="global-system-prompt-textarea"
                className="block text-xs font-medium text-muted"
              >
                {t('globalPromptLabel')}
              </label>
              <Textarea
                id="global-system-prompt-textarea"
                data-testid="global-prompt-textarea"
                className="min-h-64 font-mono text-xs"
                rows={12}
                spellCheck={false}
                value={draft}
                disabled={actionsDisabled}
                onChange={(event) => setDraft(event.target.value)}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p
                data-testid="global-prompt-byte-count"
                className={overLimit ? 'text-xs text-danger' : 'text-xs text-muted'}
              >
                {t('globalPromptBytes', {
                  count: formatNumber(byteCount, locale),
                  max: formatNumber(settings.max_bytes, locale),
                })}
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="global-prompt-reset"
                  loading={resetting}
                  disabled={actionsDisabled || (!custom && !dirty)}
                  onClick={() => void resetPrompt()}
                >
                  {t('globalPromptReset')}
                </Button>
                <Button
                  size="sm"
                  data-testid="global-prompt-save"
                  loading={saving}
                  disabled={actionsDisabled || !dirty}
                  onClick={() => void savePrompt()}
                >
                  {t('globalPromptSave')}
                </Button>
              </div>
            </div>
            {overLimit ? (
              <p role="alert" className="text-xs text-danger">
                {t('globalPromptTooLarge', {max: formatNumber(settings.max_bytes, locale)})}
              </p>
            ) : null}
            {saveError ? (
              <p role="alert" className="break-words text-xs text-danger">
                {saveError}
              </p>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
