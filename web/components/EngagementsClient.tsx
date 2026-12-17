'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import AppNav from '@/components/AppNav';
import SupervisorChat from '@/components/SupervisorChat';
import {apiFetch} from '@/lib/api';
import {useToken} from '@/lib/token';

type Engagement = {
  id: string;
  name: string;
  client: string;
  contract_ref: string;
  authorized_by: string;
  valid_from: string;
  valid_to: string;
  status: string;
  notes: string;
  created_at: string;
  updated_at: string;
};

type ScopeRule = {
  id: string;
  engagement_id: string;
  type: string;
  value: string;
  ports: string;
  note: string;
  created_at: string;
};

type Policy = {
  engagement_id: string;
  approval_mode: string;
  passive_sources_enabled: string[];
  allowed_packs_tools: string[];
  max_rate_per_min: number;
  auto_web_research: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: number;
  updated_at: string;
};

type EngagementForm = {
  name: string;
  client: string;
  contract_ref: string;
  authorized_by: string;
  valid_from: string;
  valid_to: string;
  notes: string;
};

type PolicyForm = {
  approval_mode: string;
  passive_sources_enabled: string;
  allowed_packs_tools: string;
  max_rate_per_min: string;
  auto_web_research: boolean;
  cve_watch_enabled: boolean;
  default_budget_tokens: string;
};

const EMPTY_ENGAGEMENT_FORM: EngagementForm = {
  name: '',
  client: '',
  contract_ref: '',
  authorized_by: '',
  valid_from: '',
  valid_to: '',
  notes: '',
};

const EMPTY_POLICY_FORM: PolicyForm = {
  approval_mode: 'risk_based',
  passive_sources_enabled: '',
  allowed_packs_tools: '',
  max_rate_per_min: '0',
  auto_web_research: false,
  cve_watch_enabled: false,
  default_budget_tokens: '0',
};

const SCOPE_RULE_TYPES = ['domain', 'wildcard', 'url', 'ip', 'cidr', 'port', 'exclude'];

function policyToForm(policy: Policy): PolicyForm {
  return {
    approval_mode: policy.approval_mode || 'risk_based',
    passive_sources_enabled: (policy.passive_sources_enabled ?? []).join(', '),
    allowed_packs_tools: (policy.allowed_packs_tools ?? []).join(', '),
    max_rate_per_min: String(policy.max_rate_per_min ?? 0),
    auto_web_research: Boolean(policy.auto_web_research),
    cve_watch_enabled: Boolean(policy.cve_watch_enabled),
    default_budget_tokens: String(policy.default_budget_tokens ?? 0),
  };
}

function engagementToForm(engagement: Engagement): EngagementForm {
  return {
    name: engagement.name,
    client: engagement.client,
    contract_ref: engagement.contract_ref,
    authorized_by: engagement.authorized_by,
    valid_from: displayDateForInput(engagement.valid_from),
    valid_to: displayDateForInput(engagement.valid_to),
    notes: engagement.notes,
  };
}

function displayDateForInput(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '';
  return value;
}

function displayDate(value: string): string {
  if (!value || value.startsWith('0001-01-01')) return '—';
  return value;
}

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

function intValue(value: string): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? Math.trunc(parsed) : 0;
}

export default function EngagementsClient() {
  const t = useTranslations('Engagements');
  const {token, ready} = useToken();

  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [listLoading, setListLoading] = useState(false);
  const [listError, setListError] = useState('');
  const [notice, setNotice] = useState('');
  const [creating, setCreating] = useState(false);
  const [createForm, setCreateForm] = useState<EngagementForm>(EMPTY_ENGAGEMENT_FORM);

  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selected, setSelected] = useState<Engagement | null>(null);
  const [rules, setRules] = useState<ScopeRule[]>([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const [editForm, setEditForm] = useState<EngagementForm>(EMPTY_ENGAGEMENT_FORM);
  const [policyForm, setPolicyForm] = useState<PolicyForm>(EMPTY_POLICY_FORM);
  const [ruleForm, setRuleForm] = useState({type: 'domain', value: '', ports: '', note: ''});

  const statusLabels: Record<string, string> = {
    draft: t('statusDraft'),
    active: t('statusActive'),
    archived: t('statusArchived'),
  };
  const statusText = (status: string) => statusLabels[status] ?? status;

  const refreshList = useCallback(async () => {
    if (!token) {
      setEngagements([]);
      return;
    }
    setListLoading(true);
    try {
      const body = await apiFetch<{data: Engagement[]}>('/api/v1/engagements');
      setEngagements(body.data ?? []);
      setListError('');
    } catch (err) {
      setListError((err as Error).message);
    } finally {
      setListLoading(false);
    }
  }, [token]);

  const loadDetail = useCallback(async (id: string, showLoading = true) => {
    if (showLoading) {
      setDetailLoading(true);
      setSelected(null);
      setRules([]);
    }
    try {
      const encodedId = encodeURIComponent(id);
      const [engagement, ruleBody, policy] = await Promise.all([
        apiFetch<Engagement>(`/api/v1/engagements/${encodedId}`),
        apiFetch<{data: ScopeRule[]}>(`/api/v1/engagements/${encodedId}/scope-rules`),
        apiFetch<Policy>(`/api/v1/engagements/${encodedId}/policy`),
      ]);
      setSelected(engagement);
      setEditForm(engagementToForm(engagement));
      setRules(ruleBody.data ?? []);
      setPolicyForm(policyToForm(policy));
      setDetailError('');
    } catch (err) {
      setDetailError((err as Error).message);
    } finally {
      if (showLoading) setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!ready) return;
    setSelectedId(null);
    setSelected(null);
    setRules([]);
    void refreshList();
  }, [ready, refreshList]);

  useEffect(() => {
    if (!selectedId || !token) {
      setSelected(null);
      setRules([]);
      return;
    }
    void loadDetail(selectedId, true);
  }, [selectedId, token, loadDetail]);

  async function createEngagement(event: React.FormEvent) {
    event.preventDefault();
    setCreating(true);
    try {
      const created = await apiFetch<Engagement>('/api/v1/engagements', {
        method: 'POST',
        body: JSON.stringify(createForm),
      });
      setCreateForm(EMPTY_ENGAGEMENT_FORM);
      setListError('');
      setNotice(t('created'));
      setSelectedId(created.id);
      await refreshList();
    } catch (err) {
      setNotice('');
      setListError((err as Error).message);
    } finally {
      setCreating(false);
    }
  }

  async function transitionEngagement(id: string, action: 'activate' | 'archive') {
    try {
      await apiFetch<Engagement>(`/api/v1/engagements/${encodeURIComponent(id)}/${action}`, {method: 'POST'});
      setListError('');
      setNotice(t(action === 'activate' ? 'activated' : 'archived'));
      await refreshList();
      if (selectedId === id) await loadDetail(id, false);
    } catch (err) {
      setNotice('');
      setListError((err as Error).message);
    }
  }

  async function deleteEngagement(id: string) {
    if (typeof window !== 'undefined' && !window.confirm(t('confirmDelete'))) return;
    try {
      await apiFetch(`/api/v1/engagements/${encodeURIComponent(id)}`, {method: 'DELETE'});
      setListError('');
      setDetailError('');
      setNotice(t('deleted'));
      if (selectedId === id) setSelectedId(null);
      await refreshList();
    } catch (err) {
      setNotice('');
      setListError((err as Error).message);
    }
  }

  async function saveEngagement(event: React.FormEvent) {
    event.preventDefault();
    if (!selected) return;
    try {
      const updated = await apiFetch<Engagement>(`/api/v1/engagements/${encodeURIComponent(selected.id)}`, {
        method: 'PUT',
        body: JSON.stringify(editForm),
      });
      setSelected(updated);
      setEditForm(engagementToForm(updated));
      setDetailError('');
      setNotice(t('saved'));
      await refreshList();
    } catch (err) {
      setNotice('');
      setDetailError((err as Error).message);
    }
  }

  async function addScopeRule(event: React.FormEvent) {
    event.preventDefault();
    if (!selected) return;
    try {
      await apiFetch(`/api/v1/engagements/${encodeURIComponent(selected.id)}/scope-rules`, {
        method: 'POST',
        body: JSON.stringify(ruleForm),
      });
      setRuleForm({type: ruleForm.type, value: '', ports: '', note: ''});
      setDetailError('');
      setNotice(t('saved'));
      await loadDetail(selected.id, false);
    } catch (err) {
      setNotice('');
      setDetailError((err as Error).message);
    }
  }

  async function deleteScopeRule(ruleId: string) {
    if (!selected) return;
    try {
      await apiFetch(
        `/api/v1/engagements/${encodeURIComponent(selected.id)}/scope-rules/${encodeURIComponent(ruleId)}`,
        {method: 'DELETE'},
      );
      setDetailError('');
      await loadDetail(selected.id, false);
    } catch (err) {
      setNotice('');
      setDetailError((err as Error).message);
    }
  }

  async function savePolicy(event: React.FormEvent) {
    event.preventDefault();
    if (!selected) return;
    try {
      const saved = await apiFetch<Policy>(`/api/v1/engagements/${encodeURIComponent(selected.id)}/policy`, {
        method: 'PUT',
        body: JSON.stringify({
          approval_mode: policyForm.approval_mode,
          passive_sources_enabled: splitList(policyForm.passive_sources_enabled),
          allowed_packs_tools: splitList(policyForm.allowed_packs_tools),
          max_rate_per_min: intValue(policyForm.max_rate_per_min),
          auto_web_research: policyForm.auto_web_research,
          cve_watch_enabled: policyForm.cve_watch_enabled,
          default_budget_tokens: intValue(policyForm.default_budget_tokens),
        }),
      });
      setPolicyForm(policyToForm(saved));
      setDetailError('');
      setNotice(t('policySaved'));
    } catch (err) {
      setNotice('');
      setDetailError((err as Error).message);
    }
  }

  return (
    <main style={{maxWidth: 1100, margin: '0 auto', padding: 24}}>
      <header>
        <h1>{t('title')}</h1>
      </header>

      <AppNav />

      {listError && (
        <p role="alert" style={{color: '#ff9c9c'}}>
          {listError}
        </p>
      )}
      {notice && (
        <p role="status" style={{color: '#9fe3a8'}}>
          {notice}
        </p>
      )}
      {ready && !token && <p>{t('tokenRequired')}</p>}

      <section style={{marginBottom: 32}}>
        <h2>{t('createTitle')}</h2>
        <form onSubmit={createEngagement} style={{display: 'grid', gap: 8, maxWidth: 640}}>
          <input
            value={createForm.name}
            onChange={(e) => setCreateForm({...createForm, name: e.target.value})}
            placeholder={t('name')}
            aria-label={t('name')}
            required
          />
          <input
            value={createForm.client}
            onChange={(e) => setCreateForm({...createForm, client: e.target.value})}
            placeholder={t('client')}
            aria-label={t('client')}
          />
          <input
            value={createForm.contract_ref}
            onChange={(e) => setCreateForm({...createForm, contract_ref: e.target.value})}
            placeholder={t('contractRef')}
            aria-label={t('contractRef')}
          />
          <input
            value={createForm.authorized_by}
            onChange={(e) => setCreateForm({...createForm, authorized_by: e.target.value})}
            placeholder={t('authorizedBy')}
            aria-label={t('authorizedBy')}
          />
          <input
            value={createForm.valid_from}
            onChange={(e) => setCreateForm({...createForm, valid_from: e.target.value})}
            placeholder={`${t('validFrom')} — ${t('datesHint')}`}
            aria-label={t('validFrom')}
          />
          <input
            value={createForm.valid_to}
            onChange={(e) => setCreateForm({...createForm, valid_to: e.target.value})}
            placeholder={t('validTo')}
            aria-label={t('validTo')}
          />
          <textarea
            value={createForm.notes}
            onChange={(e) => setCreateForm({...createForm, notes: e.target.value})}
            placeholder={t('notes')}
            aria-label={t('notes')}
            rows={2}
          />
          <button type="submit" disabled={creating || !token}>
            {t('create')}
          </button>
        </form>
      </section>

      <section style={{marginBottom: 32}}>
        <h2>{t('listTitle')}</h2>
        {listLoading && <p>{t('loading')}</p>}
        {!listLoading && engagements.length === 0 ? (
          <p>{t('empty')}</p>
        ) : (
          <table style={{width: '100%', borderCollapse: 'collapse'}}>
            <thead>
              <tr>
                <th align="left">{t('name')}</th>
                <th align="left">{t('client')}</th>
                <th align="left">{t('status')}</th>
                <th align="left">{t('validFrom')}</th>
                <th align="left">{t('validTo')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {engagements.map((engagement) => (
                <tr key={engagement.id} style={{background: selectedId === engagement.id ? '#141c33' : undefined}}>
                  <td>{engagement.name}</td>
                  <td>{engagement.client}</td>
                  <td>{statusText(engagement.status)}</td>
                  <td>{displayDate(engagement.valid_from)}</td>
                  <td>{displayDate(engagement.valid_to)}</td>
                  <td>
                    <button type="button" onClick={() => setSelectedId(engagement.id)}>
                      {t('open')}
                    </button>{' '}
                    <button
                      type="button"
                      disabled={engagement.status === 'active'}
                      onClick={() => transitionEngagement(engagement.id, 'activate')}
                    >
                      {t('activate')}
                    </button>{' '}
                    <button
                      type="button"
                      disabled={engagement.status === 'archived'}
                      onClick={() => transitionEngagement(engagement.id, 'archive')}
                    >
                      {t('archive')}
                    </button>{' '}
                    <button type="button" onClick={() => deleteEngagement(engagement.id)}>
                      {t('delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section>
        <h2>{t('detailTitle')}</h2>
        {!selectedId ? (
          <p>{t('selectPrompt')}</p>
        ) : detailLoading ? (
          <p>{t('loading')}</p>
        ) : detailError && !selected ? (
          <p role="alert" style={{color: '#ff9c9c'}}>
            {detailError}
          </p>
        ) : selected ? (
          <div>
            {detailError && (
              <p role="alert" style={{color: '#ff9c9c'}}>
                {detailError}
              </p>
            )}
            <h3>
              {selected.name} <span style={{fontSize: 14, color: '#8fa2c8'}}>({statusText(selected.status)})</span>
            </h3>
            <dl style={{display: 'grid', gridTemplateColumns: 'max-content 1fr', gap: '4px 12px'}}>
              <dt>{t('client')}</dt>
              <dd>{selected.client || '—'}</dd>
              <dt>{t('contractRef')}</dt>
              <dd>{selected.contract_ref || '—'}</dd>
              <dt>{t('authorizedBy')}</dt>
              <dd>{selected.authorized_by || '—'}</dd>
              <dt>{t('validFrom')}</dt>
              <dd>{displayDate(selected.valid_from)}</dd>
              <dt>{t('validTo')}</dt>
              <dd>{displayDate(selected.valid_to)}</dd>
              <dt>{t('notes')}</dt>
              <dd>{selected.notes || '—'}</dd>
            </dl>
            <p style={{display: 'flex', gap: 8, flexWrap: 'wrap'}}>
              <button
                type="button"
                disabled={selected.status === 'active'}
                onClick={() => transitionEngagement(selected.id, 'activate')}
              >
                {t('activate')}
              </button>
              <button
                type="button"
                disabled={selected.status === 'archived'}
                onClick={() => transitionEngagement(selected.id, 'archive')}
              >
                {t('archive')}
              </button>
              <button type="button" onClick={() => deleteEngagement(selected.id)}>
                {t('delete')}
              </button>
            </p>

            <h3>{t('editTitle')}</h3>
            <form onSubmit={saveEngagement} style={{display: 'grid', gap: 8, maxWidth: 640}}>
              <input
                value={editForm.name}
                onChange={(e) => setEditForm({...editForm, name: e.target.value})}
                placeholder={t('name')}
                aria-label={t('name')}
                required
              />
              <input
                value={editForm.client}
                onChange={(e) => setEditForm({...editForm, client: e.target.value})}
                placeholder={t('client')}
                aria-label={t('client')}
              />
              <input
                value={editForm.contract_ref}
                onChange={(e) => setEditForm({...editForm, contract_ref: e.target.value})}
                placeholder={t('contractRef')}
                aria-label={t('contractRef')}
              />
              <input
                value={editForm.authorized_by}
                onChange={(e) => setEditForm({...editForm, authorized_by: e.target.value})}
                placeholder={t('authorizedBy')}
                aria-label={t('authorizedBy')}
              />
              <input
                value={editForm.valid_from}
                onChange={(e) => setEditForm({...editForm, valid_from: e.target.value})}
                placeholder={`${t('validFrom')} — ${t('datesHint')}`}
                aria-label={t('validFrom')}
              />
              <input
                value={editForm.valid_to}
                onChange={(e) => setEditForm({...editForm, valid_to: e.target.value})}
                placeholder={t('validTo')}
                aria-label={t('validTo')}
              />
              <textarea
                value={editForm.notes}
                onChange={(e) => setEditForm({...editForm, notes: e.target.value})}
                placeholder={t('notes')}
                aria-label={t('notes')}
                rows={2}
              />
              <button type="submit">{t('save')}</button>
            </form>

            <h3>{t('scopeTitle')}</h3>
            {rules.length === 0 ? (
              <p>{t('scopeEmpty')}</p>
            ) : (
              <table style={{width: '100%', borderCollapse: 'collapse'}}>
                <thead>
                  <tr>
                    <th align="left">{t('scopeType')}</th>
                    <th align="left">{t('scopeValue')}</th>
                    <th align="left">{t('scopePorts')}</th>
                    <th align="left">{t('scopeNote')}</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rules.map((rule) => (
                    <tr key={rule.id}>
                      <td>{rule.type}</td>
                      <td>{rule.value}</td>
                      <td>{rule.ports || '—'}</td>
                      <td>{rule.note || '—'}</td>
                      <td>
                        <button type="button" onClick={() => deleteScopeRule(rule.id)}>
                          {t('scopeDelete')}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <form onSubmit={addScopeRule} style={{display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 12}}>
              <select
                value={ruleForm.type}
                onChange={(e) => setRuleForm({...ruleForm, type: e.target.value})}
                aria-label={t('scopeType')}
              >
                {SCOPE_RULE_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {type}
                  </option>
                ))}
              </select>
              <input
                value={ruleForm.value}
                onChange={(e) => setRuleForm({...ruleForm, value: e.target.value})}
                placeholder={t('scopeValue')}
                aria-label={t('scopeValue')}
                required
              />
              <input
                value={ruleForm.ports}
                onChange={(e) => setRuleForm({...ruleForm, ports: e.target.value})}
                placeholder={t('scopePorts')}
                aria-label={t('scopePorts')}
              />
              <input
                value={ruleForm.note}
                onChange={(e) => setRuleForm({...ruleForm, note: e.target.value})}
                placeholder={t('scopeNote')}
                aria-label={t('scopeNote')}
              />
              <button type="submit">{t('scopeAdd')}</button>
            </form>

            <h3>{t('policyTitle')}</h3>
            <form onSubmit={savePolicy} style={{display: 'grid', gap: 8, maxWidth: 640}}>
              <label>
                {t('approvalMode')}{' '}
                <select
                  value={policyForm.approval_mode}
                  onChange={(e) => setPolicyForm({...policyForm, approval_mode: e.target.value})}
                >
                  <option value="risk_based">{t('approvalModeRiskBased')}</option>
                  <option value="strict">{t('approvalModeStrict')}</option>
                </select>
              </label>
              <input
                value={policyForm.passive_sources_enabled}
                onChange={(e) => setPolicyForm({...policyForm, passive_sources_enabled: e.target.value})}
                placeholder={t('passiveSources')}
                aria-label={t('passiveSources')}
              />
              <input
                value={policyForm.allowed_packs_tools}
                onChange={(e) => setPolicyForm({...policyForm, allowed_packs_tools: e.target.value})}
                placeholder={t('allowedTools')}
                aria-label={t('allowedTools')}
              />
              <label>
                {t('maxRatePerMin')}{' '}
                <input
                  type="number"
                  min={0}
                  value={policyForm.max_rate_per_min}
                  onChange={(e) => setPolicyForm({...policyForm, max_rate_per_min: e.target.value})}
                />
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={policyForm.auto_web_research}
                  onChange={(e) => setPolicyForm({...policyForm, auto_web_research: e.target.checked})}
                />{' '}
                {t('autoWebResearch')}
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={policyForm.cve_watch_enabled}
                  onChange={(e) => setPolicyForm({...policyForm, cve_watch_enabled: e.target.checked})}
                />{' '}
                {t('cveWatchEnabled')}
              </label>
              <label>
                {t('defaultBudgetTokens')}{' '}
                <input
                  type="number"
                  min={0}
                  value={policyForm.default_budget_tokens}
                  onChange={(e) => setPolicyForm({...policyForm, default_budget_tokens: e.target.value})}
                />
              </label>
              <button type="submit">{t('savePolicy')}</button>
            </form>

            <SupervisorChat engagementId={selected.id} />
          </div>
        ) : null}
      </section>
    </main>
  );
}
