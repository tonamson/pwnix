'use client';

import {useEffect, useMemo, useState} from 'react';
import {useTranslations} from 'next-intl';
import {DataTable, Input, Badge} from '@/components/ui';
import {apiFetch} from '@/lib/api';
import {errorMessage} from '@/lib/run';

type Entry = {
  pattern: string;
  category: string;
  risk: string;
  description: string;
  source: string;
};

type Policy = {
  destructive: Entry[];
  opaque: Entry[];
  persistence: Entry[];
  custom: Entry[];
  owner_authorized: Entry[];
};

type State =
  | {kind: 'loading'}
  | {kind: 'ok'; policy: Policy}
  | {kind: 'error'; message: string};

export default function CommandGuardClient() {
  const t = useTranslations('SettingsCommandGuard');
  const [state, setState] = useState<State>({kind: 'loading'});
  const [query, setQuery] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    setState({kind: 'loading'});
    apiFetch<Policy>('/api/v1/settings/command-guard', {signal: controller.signal})
      .then((policy) => setState({kind: 'ok', policy}))
      .catch((err: unknown) => {
        if ((err as {name?: string})?.name === 'AbortError') return;
        setState({kind: 'error', message: errorMessage(err)});
      });
    return () => controller.abort();
  }, []);

  const rows = useMemo<Entry[]>(() => {
    if (state.kind !== 'ok') return [];
    const p = state.policy;
    const all = [...p.destructive, ...p.opaque, ...p.persistence, ...p.custom, ...p.owner_authorized];
    const q = query.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (r) =>
        r.pattern.toLowerCase().includes(q) ||
        r.category.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q),
    );
  }, [state, query]);

  const riskTone = (risk: string): 'danger' | 'warning' | 'success' | 'info' => {
    if (risk === 'hard_block') return 'danger';
    if (risk === 'escalate_approval') return 'warning';
    if (risk === 'allow_autonomous') return 'success';
    return 'info';
  };

  return (
    <div className="space-y-6">
      <header className="space-y-1">
        <h2 className="text-lg font-semibold text-text">{t('title')}</h2>
        <p className="text-sm text-muted">{t('subtitle')}</p>
      </header>

      <div className="max-w-md">
        <Input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={t('searchPlaceholder')}
          aria-label={t('searchPlaceholder')}
        />
      </div>

      <DataTable<Entry>
        caption={t('tableCaption')}
        getRowId={(r) => `${r.source}:${r.pattern}`}
        loading={state.kind === 'loading'}
        error={state.kind === 'error' ? state.message : undefined}
        rows={rows}
        columns={[
          {key: 'pattern', header: t('colPattern'), render: (r) => <code className="font-mono text-xs">{r.pattern}</code>},
          {
            key: 'category',
            header: t('colCategory'),
            render: (r) => <Badge tone={riskTone(r.risk)}>{r.category}</Badge>,
          },
          {key: 'risk', header: t('colRisk'), render: (r) => <span className="font-mono text-xs text-muted">{r.risk}</span>},
          {key: 'description', header: t('colDescription'), render: (r) => <span className="text-sm">{r.description}</span>},
        ]}
      />
    </div>
  );
}
