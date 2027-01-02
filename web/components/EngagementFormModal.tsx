'use client';

import {useEffect, useId, useRef, useState} from 'react';
import {useTranslations} from 'next-intl';
import {Button, Input, Modal, Textarea} from '@/components/ui';
import {useUiMode} from '@/components/use-ui-mode';
import type {Engagement, EngagementInput} from '@/lib/types';
import {isPrivateHost} from '@/lib/netScope.mjs';

type TestType = 'blackbox' | 'whitebox';
type EnvironmentChoice = 'lab' | 'production';

type EngagementFormValues = {
  testType: TestType;
  environment: EnvironmentChoice | '';
  target: string;
  name: string;
  client: string;
  contract_ref: string;
  authorized_by: string;
  valid_from: string;
  valid_to: string;
  notes: string;
};

type FieldErrors = Partial<Record<keyof EngagementFormValues, string>>;

const EMPTY_FORM: EngagementFormValues = {
  testType: 'blackbox',
  // Unselected: the operator must declare lab or production. Defaulting to
  // either side is unsafe — lab skips Tor, production forces it.
  environment: '',
  target: '',
  name: '',
  client: '',
  contract_ref: '',
  authorized_by: '',
  valid_from: '',
  valid_to: '',
  notes: '',
};

const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function displayDateForInput(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '';
  return value;
}

function engagementToForm(engagement: Engagement): EngagementFormValues {
  const testType: TestType = engagement.test_type === 'whitebox' ? 'whitebox' : 'blackbox';
  return {
    testType,
    environment: engagement.environment === 'production' ? 'production' : 'lab',
    // In edit mode the blackbox target lives in scope rules (edited elsewhere),
    // so only whitebox shows its source here.
    target: testType === 'whitebox' ? engagement.source_ref ?? '' : '',
    name: engagement.name,
    client: engagement.client,
    contract_ref: engagement.contract_ref,
    authorized_by: engagement.authorized_by,
    valid_from: displayDateForInput(engagement.valid_from),
    valid_to: displayDateForInput(engagement.valid_to),
    notes: engagement.notes,
  };
}

function isValidRFC3339(value: string): boolean {
  if (!RFC3339_RE.test(value)) return false;
  return !Number.isNaN(Date.parse(value));
}

// deriveName makes a readable engagement name from the target: the host for a
// URL, the repo/last path segment otherwise.
function deriveName(target: string): string {
  const trimmed = target.trim();
  if (trimmed === '') return '';
  try {
    const url = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
    const host = url.hostname;
    const last = url.pathname.split('/').filter(Boolean).pop();
    return last ? `${host}/${last}` : host;
  } catch {
    const seg = trimmed.replace(/\.git$/, '').split(/[\\/]/).filter(Boolean).pop();
    return seg ?? trimmed;
  }
}

export type EngagementFormModalProps = {
  open: boolean;
  mode: 'create' | 'edit';
  initial?: Engagement | null;
  submitting?: boolean;
  serverError?: string;
  onClose: () => void;
  // scopeTarget is the blackbox target to auto-add as a scope rule (create only).
  onSubmit: (input: EngagementInput, scopeTarget?: string) => void;
};

export default function EngagementFormModal({
  open,
  mode,
  initial = null,
  submitting = false,
  serverError = '',
  onClose,
  onSubmit,
}: EngagementFormModalProps) {
  const t = useTranslations('Engagements');
  const [uiMode] = useUiMode();
  const baseId = useId();
  const formId = `${baseId}-form`;
  const targetInputRef = useRef<HTMLInputElement>(null);
  const [form, setForm] = useState<EngagementFormValues>(EMPTY_FORM);
  const [errors, setErrors] = useState<FieldErrors>({});

  useEffect(() => {
    if (!open) return;
    setForm(mode === 'edit' && initial ? engagementToForm(initial) : EMPTY_FORM);
    setErrors({});
  }, [open, mode, initial]);

  function update(field: keyof EngagementFormValues, value: string) {
    setForm((current) => ({...current, [field]: value}));
    setErrors((current) => {
      const fields: (keyof EngagementFormValues)[] =
        field === 'valid_from' || field === 'valid_to'
          ? ['valid_from', 'valid_to']
          : [field];
      if (!fields.some((name) => current[name])) return current;
      const next = {...current};
      for (const name of fields) delete next[name];
      return next;
    });
  }

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const nextErrors: FieldErrors = {};
    const target = form.target.trim();
    const validFrom = form.valid_from.trim();
    const validTo = form.valid_to.trim();
    const isWhitebox = form.testType === 'whitebox';
    const isEdit = mode === 'edit';

    // In edit mode the blackbox target lives in scope rules (edited in the
    // Scope tab); only create (or whitebox source) requires a target here.
    if ((!isEdit || isWhitebox) && target === '') nextErrors.target = t('targetRequired');
    if (form.environment === '') nextErrors.environment = t('environmentRequired');
    if (validFrom !== '' && !isValidRFC3339(validFrom)) {
      nextErrors.valid_from = t('validFromInvalid');
    }
    if (validTo !== '' && !isValidRFC3339(validTo)) {
      nextErrors.valid_to = t('validToInvalid');
    }
    if (!nextErrors.valid_from && !nextErrors.valid_to && validFrom !== '' && validTo !== '') {
      if (Date.parse(validTo) <= Date.parse(validFrom)) {
        nextErrors.valid_to = t('validRangeInvalid');
      }
    }
    setErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) return;

    const name = form.name.trim() || (isEdit ? initial?.name || '' : deriveName(target));
    onSubmit(
      {
        name,
        client: form.client.trim(),
        contract_ref: form.contract_ref.trim(),
        authorized_by: form.authorized_by.trim(),
        valid_from: validFrom,
        valid_to: validTo,
        notes: form.notes.trim(),
        test_type: form.testType,
        environment: form.environment,
        source_ref: isWhitebox ? target : '',
      },
      // Blackbox target becomes a scope rule on create; whitebox stores source only.
      mode === 'create' && !isWhitebox ? target : undefined,
    );
  }

  function fieldError(field: keyof EngagementFormValues) {
    const message = errors[field];
    if (!message) return null;
    return (
      <p id={`${baseId}-${field}-error`} className="text-xs text-danger">
        {message}
      </p>
    );
  }

  const isWhitebox = form.testType === 'whitebox';
  const typeButton = (type: TestType, label: string, hint: string) => {
    const active = form.testType === type;
    return (
      <button
        type="button"
        aria-pressed={active}
        onClick={() => update('testType', type)}
        className={`flex-1 rounded-none border px-3 py-2 text-left transition ${
          active
            ? 'border-primary bg-primary/10 text-fg'
            : 'border-border bg-surface text-muted hover:border-primary/50'
        }`}
      >
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs text-muted">{hint}</span>
      </button>
    );
  };
  const envButton = (choice: EnvironmentChoice, label: string) => {
    const active = form.environment === choice;
    return (
      <button
        type="button"
        aria-pressed={active}
        onClick={() => update('environment', choice)}
        className={`flex-1 rounded-none border px-3 py-2 text-center text-sm font-medium transition ${
          active
            ? 'border-primary bg-primary/10 text-fg'
            : 'border-border bg-surface text-muted hover:border-primary/50'
        }`}
      >
        {label}
      </button>
    );
  };

  return (
    <Modal
      open={open}
      onClose={submitting ? () => undefined : onClose}
      title={mode === 'create' ? t('createTitle') : t('editTitle')}
      closeLabel={t('close')}
      size="lg"
      initialFocusRef={targetInputRef}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={submitting}>
            {t('cancel')}
          </Button>
          <Button type="submit" form={formId} loading={submitting}>
            {mode === 'create' ? t('create') : t('save')}
          </Button>
        </>
      }
    >
      <form id={formId} onSubmit={handleSubmit} noValidate className="space-y-4">
        {serverError ? (
          <div
            role="alert"
            className="rounded-none border border-danger/40 bg-danger/10 px-3 py-2 text-sm text-danger"
          >
            {serverError}
          </div>
        ) : null}

        <fieldset className="space-y-1">
          <legend className="text-xs font-medium text-muted">{t('testType')}</legend>
          <div className="flex gap-2">
            {typeButton('blackbox', t('blackbox'), t('blackboxHint'))}
            {typeButton('whitebox', t('whitebox'), t('whiteboxHint'))}
          </div>
        </fieldset>

        <fieldset className="space-y-1">
          <legend className="text-xs font-medium text-muted">{t('environmentLabel')}</legend>
          <div className="flex gap-2">
            {envButton('lab', t('environmentLab'))}
            {envButton('production', t('environmentProduction'))}
          </div>
          {fieldError('environment')}
          <p className="text-xs text-muted">{t('environmentHint')}</p>
          {form.environment === 'production' && isPrivateHost(form.target) ? (
            <p
              role="status"
              className="rounded-none border border-warning/40 bg-warning/10 px-2 py-1 text-xs"
            >
              {t('environmentPrivateWarning')}
            </p>
          ) : null}
        </fieldset>

        {mode === 'create' || isWhitebox ? (
          <div className="space-y-1">
            <label htmlFor={`${baseId}-target`} className="text-sm font-medium text-fg">
              {isWhitebox ? t('targetWhiteboxLabel') : t('targetBlackboxLabel')}
            </label>
            <Input
              ref={targetInputRef}
              id={`${baseId}-target`}
              value={form.target}
              onChange={(event) => update('target', event.target.value)}
              placeholder={isWhitebox ? t('targetWhiteboxPlaceholder') : t('targetBlackboxPlaceholder')}
              aria-invalid={errors.target ? true : undefined}
              aria-describedby={errors.target ? `${baseId}-target-error` : undefined}
            />
            {fieldError('target')}
          </div>
        ) : null}

        <div className="space-y-1">
          <label htmlFor={`${baseId}-name`} className="text-xs font-medium text-muted">
            {t('nameOptional')}
          </label>
          <Input
            id={`${baseId}-name`}
            value={form.name}
            onChange={(event) => update('name', event.target.value)}
            placeholder={deriveName(form.target) || undefined}
          />
        </div>

        {uiMode === 'advanced' ? (
        <details className="rounded-none border border-border bg-surface px-3 py-2">
          <summary className="cursor-pointer text-xs font-medium text-muted">
            {t('advancedLegend')}
          </summary>
          <div className="mt-3 space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor={`${baseId}-client`} className="text-xs font-medium text-muted">
                  {t('client')}
                </label>
                <Input
                  id={`${baseId}-client`}
                  value={form.client}
                  onChange={(event) => update('client', event.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor={`${baseId}-contract`} className="text-xs font-medium text-muted">
                  {t('contractRef')}
                </label>
                <Input
                  id={`${baseId}-contract`}
                  value={form.contract_ref}
                  onChange={(event) => update('contract_ref', event.target.value)}
                />
              </div>
            </div>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-authorized`} className="text-xs font-medium text-muted">
                {t('authorizedBy')}
              </label>
              <Input
                id={`${baseId}-authorized`}
                value={form.authorized_by}
                onChange={(event) => update('authorized_by', event.target.value)}
              />
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor={`${baseId}-from`} className="text-xs font-medium text-muted">
                  {t('validFrom')}
                </label>
                <Input
                  id={`${baseId}-from`}
                  value={form.valid_from}
                  onChange={(event) => update('valid_from', event.target.value)}
                  placeholder="2026-12-17T00:00:00Z"
                  aria-invalid={errors.valid_from ? true : undefined}
                  aria-describedby={
                    errors.valid_from
                      ? `${baseId}-valid_from-error ${baseId}-dates-hint`
                      : `${baseId}-dates-hint`
                  }
                />
                {fieldError('valid_from')}
              </div>
              <div className="space-y-1">
                <label htmlFor={`${baseId}-to`} className="text-xs font-medium text-muted">
                  {t('validTo')}
                </label>
                <Input
                  id={`${baseId}-to`}
                  value={form.valid_to}
                  onChange={(event) => update('valid_to', event.target.value)}
                  placeholder="2026-12-31T23:59:59Z"
                  aria-invalid={errors.valid_to ? true : undefined}
                  aria-describedby={errors.valid_to ? `${baseId}-valid_to-error` : undefined}
                />
                {fieldError('valid_to')}
              </div>
            </div>
            <p id={`${baseId}-dates-hint`} className="text-xs text-muted">
              {t('datesHint')}
            </p>

            <div className="space-y-1">
              <label htmlFor={`${baseId}-notes`} className="text-xs font-medium text-muted">
                {t('notes')}
              </label>
              <Textarea
                id={`${baseId}-notes`}
                value={form.notes}
                onChange={(event) => update('notes', event.target.value)}
                rows={3}
              />
            </div>
          </div>
        </details>
        ) : null}
      </form>
    </Modal>
  );
}
