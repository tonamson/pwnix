'use client';

import {useEffect, useId, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Button, Input, Modal, useToast} from '@/components/ui';
import {useToken} from '@/lib/token';

export function TokenBanner({onOpenToken}: {onOpenToken: () => void}) {
  const t = useTranslations('Shell');
  const {token, ready} = useToken();
  const headingId = useId();

  if (!ready || token) return null;

  return (
    <section
      aria-labelledby={headingId}
      className="mb-6 flex flex-col gap-3 rounded-card border border-warning/40 bg-surface p-4 sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex items-start gap-3">
        <span
          aria-hidden="true"
          className="mt-0.5 inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-card bg-warning/15 text-warning"
        >
          <svg
            className="h-4 w-4"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth={1.8}
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <circle cx="8" cy="15" r="4" />
            <path d="M10.8 12.2L20 3M15 8l3 3M18 5l2 2" />
          </svg>
        </span>
        <div>
          <h2 id={headingId} className="text-sm font-semibold text-text">
            {t('tokenBannerTitle')}
          </h2>
          <p className="mt-1 text-sm text-muted">{t('tokenBannerBody')}</p>
        </div>
      </div>
      <Button size="sm" onClick={onOpenToken} className="shrink-0 self-start sm:self-auto">
        {t('tokenBannerAction')}
      </Button>
    </section>
  );
}

export function TokenModal({open, onClose}: {open: boolean; onClose: () => void}) {
  const t = useTranslations('Shell');
  const {toast} = useToast();
  const {token, ready, saveToken, clearToken} = useToken();
  const inputId = useId();
  const statusId = useId();
  const errorId = useId();
  const [value, setValue] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    setValue('');
    setError('');
  }, [open]);

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const trimmed = value.trim();
    if (!trimmed) {
      setError(t('tokenEmptyError'));
      return;
    }
    saveToken(trimmed);
    setValue('');
    setError('');
    toast({title: t('tokenSaved'), tone: 'success'});
    onClose();
  }

  function handleClear() {
    clearToken();
    setValue('');
    setError('');
    toast({title: t('tokenCleared'), tone: 'info'});
    onClose();
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('tokenModalTitle')}
      description={t('tokenModalDescription')}
      closeLabel={t('tokenClose')}
      size="sm"
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor={inputId} className="mb-1 block text-sm font-medium text-text">
            {t('tokenInputLabel')}
          </label>
          <Input
            id={inputId}
            type="password"
            value={value}
            onChange={(event) => {
              setValue(event.target.value);
              if (error) setError('');
            }}
            placeholder={t('tokenInputPlaceholder')}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? `${statusId} ${errorId}` : statusId}
          />
          <p id={statusId} className="mt-1.5 text-xs text-muted">
            {ready && token ? t('tokenStatusSet') : t('tokenStatusMissing')}
          </p>
          {error ? (
            <p id={errorId} role="alert" className="mt-1.5 text-xs text-danger">
              {error}
            </p>
          ) : null}
        </div>
        <div className="flex flex-wrap justify-end gap-2">
          {ready && token ? (
            <Button type="button" variant="secondary" onClick={handleClear}>
              {t('tokenClear')}
            </Button>
          ) : null}
          <Button type="button" variant="ghost" onClick={onClose}>
            {t('tokenCancel')}
          </Button>
          <Button type="submit">{t('tokenSave')}</Button>
        </div>
      </form>
    </Modal>
  );
}

export default function TokenGate() {
  const [open, setOpen] = useState(false);
  return (
    <>
      <TokenBanner onOpenToken={() => setOpen(true)} />
      <TokenModal open={open} onClose={() => setOpen(false)} />
    </>
  );
}
