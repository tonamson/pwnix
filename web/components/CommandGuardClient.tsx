'use client';

import {useCallback, useEffect, useMemo, useState, type FormEvent} from 'react';
import {useTranslations} from 'next-intl';
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTable,
  FormField,
  Input,
  Modal,
  Select,
} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {errorMessage} from '@/lib/run';

const API = '/api/v1/settings/command-guard';

type Rule = {
  id: string;
  kind: 'command' | 'prefix' | 'contains';
  pattern: string;
  category: 'destructive' | 'persistence';
  scope: 'local' | 'all';
  description: string;
  enabled: boolean;
};

// Logic rules in code and the environment lists: shown, never edited here.
type Fixed = {pattern: string; category: string; scope?: string; description: string; source: string};

type Policy = {rules: Rule[]; locked: Fixed[]; owner_authorized: Fixed[]};

type Row = {key: string; id?: string; pattern: string; category: string; scope?: string; description: string};

const EMPTY: Rule = {
  id: '',
  kind: 'command',
  pattern: '',
  category: 'destructive',
  scope: 'local',
  description: '',
  enabled: true,
};

export default function CommandGuardClient() {
  const t = useTranslations('SettingsCommandGuard');
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [query, setQuery] = useState('');
  const [draft, setDraft] = useState<Rule | null>(null);
  const [removing, setRemoving] = useState<Rule | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setPolicy(await apiFetch<Policy>(API));
      setLoadError('');
    } catch (err) {
      setLoadError(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function write(path: string, method: string, body?: Rule) {
    setBusy(true);
    setActionError('');
    try {
      await apiFetch(path, {method, body: body ? JSON.stringify(body) : undefined});
      setDraft(null);
      setRemoving(null);
      await load();
    } catch (err) {
      setActionError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  const save = (rule: Rule) =>
    rule.id ? write(`${API}/${encodeURIComponent(rule.id)}`, 'PUT', rule) : write(API, 'POST', rule);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (draft) void save(draft);
  }

  const rows = useMemo<Row[]>(() => {
    if (!policy) return [];
    const fixed = [...policy.locked, ...policy.owner_authorized];
    const all: Row[] = [
      ...policy.rules.map((r) => ({...r, key: r.id})),
      ...fixed.map((f) => ({
        key: `${f.source}:${f.pattern}`,
        pattern: f.pattern,
        category: f.category,
        scope: f.scope,
        description: f.description,
      })),
    ];
    const q = query.trim().toLowerCase();
    if (!q) return all;
    return all.filter((r) => `${r.pattern} ${r.category} ${r.description}`.toLowerCase().includes(q));
  }, [policy, query]);

  const scopeLabel = (scope?: string) => (scope === 'all' ? t('scopeAll') : scope ? t('scopeLocal') : '');

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </header>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Input
          className="max-w-md"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t('searchPlaceholder')}
          aria-label={t('searchPlaceholder')}
        />
        <Button
          onClick={() => {
            setActionError('');
            setDraft(EMPTY);
          }}
        >
          {t('add')}
        </Button>
      </div>

      {actionError && !draft ? <p role="alert" className="text-sm text-danger">{actionError}</p> : null}

      <DataTable<Row>
        caption={t('tableCaption')}
        getRowId={(r) => r.key}
        loading={!policy && !loadError}
        error={loadError || undefined}
        onRetry={() => void load()}
        rows={rows}
        columns={[
          {key: 'pattern', header: t('colPattern'), render: (r) => <code className="font-mono text-xs">{r.pattern}</code>},
          {
            key: 'category',
            header: t('colCategory'),
            render: (r) => (
              <Badge tone={r.category === 'persistence' ? 'warning' : 'danger'}>{r.category}</Badge>
            ),
          },
          {key: 'scope', header: t('colScope'), render: (r) => <span className="text-xs">{scopeLabel(r.scope)}</span>},
          {key: 'description', header: t('colDescription'), render: (r) => <span className="text-sm">{r.description}</span>},
        ]}
        rowActions={(r) => {
          if (!r.id) return <Badge tone="info">{t('locked')}</Badge>;
          const rule = policy?.rules.find((x) => x.id === r.id);
          if (!rule) return null;
          return (
            <div className="flex justify-end gap-1.5">
              <Button variant="secondary" size="sm" disabled={busy} onClick={() => void save({...rule, enabled: !rule.enabled})}>
                {rule.enabled ? t('disable') : t('enable')}
              </Button>
              <Button variant="ghost" size="sm" disabled={busy} onClick={() => {
                setActionError('');
                setDraft(rule);
              }}>
                {t('edit')}
              </Button>
              <Button variant="ghost" size="sm" disabled={busy} onClick={() => setRemoving(rule)}>
                {t('remove')}
              </Button>
            </div>
          );
        }}
      />

      {draft ? (
        <Modal open onClose={() => setDraft(null)} title={draft.id ? t('editTitle') : t('addTitle')} closeLabel={t('cancel')}>
          <form className="space-y-4" onSubmit={submit}>
            <FormField label={t('fieldKind')} id="rule-kind">
              <Select id="rule-kind" value={draft.kind} onChange={(e) => setDraft({...draft, kind: e.target.value as Rule['kind']})}>
                <option value="command">{t('kindCommand')}</option>
                <option value="prefix">{t('kindPrefix')}</option>
                <option value="contains">{t('kindContains')}</option>
              </Select>
            </FormField>
            <FormField label={t('colPattern')} id="rule-pattern">
              <Input id="rule-pattern" required maxLength={200} value={draft.pattern} onChange={(e) => setDraft({...draft, pattern: e.target.value})} />
            </FormField>
            <FormField label={t('colCategory')} id="rule-category">
              <Select id="rule-category" value={draft.category} onChange={(e) => setDraft({...draft, category: e.target.value as Rule['category']})}>
                <option value="destructive">{t('categoryDestructive')}</option>
                <option value="persistence">{t('categoryPersistence')}</option>
              </Select>
            </FormField>
            <FormField label={t('colScope')} id="rule-scope">
              <Select id="rule-scope" value={draft.scope} onChange={(e) => setDraft({...draft, scope: e.target.value as Rule['scope']})}>
                <option value="local">{t('scopeLocal')}</option>
                <option value="all">{t('scopeAll')}</option>
              </Select>
            </FormField>
            <FormField label={t('colDescription')} id="rule-description">
              <Input id="rule-description" value={draft.description} onChange={(e) => setDraft({...draft, description: e.target.value})} />
            </FormField>
            {actionError ? <p role="alert" className="text-sm text-danger">{actionError}</p> : null}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" onClick={() => setDraft(null)}>{t('cancel')}</Button>
              <Button type="submit" loading={busy}>{t('save')}</Button>
            </div>
          </form>
        </Modal>
      ) : null}

      <ConfirmDialog
        open={removing !== null}
        title={t('removeTitle')}
        description={removing?.pattern}
        confirmLabel={t('remove')}
        cancelLabel={t('cancel')}
        loading={busy}
        onConfirm={() => {
          if (removing) void write(`${API}/${encodeURIComponent(removing.id)}`, 'DELETE');
        }}
        onCancel={() => setRemoving(null)}
      />
    </div>
  );
}
