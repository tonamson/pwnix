'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import AppNav from '@/components/AppNav';
import {apiFetch} from '@/lib/api';
import {useToken} from '@/lib/token';

type RateLimitSettings = {
  default_requests_per_minute: number;
  default_burst: number;
  default_max_concurrent: number;
  default_dns_queries_per_minute: number;
  default_max_requests_per_run_per_domain: number;
  updated_at: string;
  updated_by: string;
};

type RateLimitRule = {
  id: string;
  pattern: string;
  requests_per_minute: number;
  burst: number;
  max_concurrent: number;
  dns_queries_per_minute: number;
  max_requests_per_run_per_domain: number;
  enabled: boolean;
  note: string;
  updated_at: string;
};

type SettingsForm = {
  default_requests_per_minute: string;
  default_burst: string;
  default_max_concurrent: string;
  default_dns_queries_per_minute: string;
  default_max_requests_per_run_per_domain: string;
};

type RuleForm = {
  pattern: string;
  requests_per_minute: string;
  burst: string;
  max_concurrent: string;
  dns_queries_per_minute: string;
  max_requests_per_run_per_domain: string;
  enabled: boolean;
  note: string;
};

const EMPTY_SETTINGS_FORM: SettingsForm = {
  default_requests_per_minute: '5',
  default_burst: '2',
  default_max_concurrent: '1',
  default_dns_queries_per_minute: '5',
  default_max_requests_per_run_per_domain: '0',
};

const EMPTY_RULE_FORM: RuleForm = {
  pattern: '',
  requests_per_minute: '',
  burst: '',
  max_concurrent: '',
  dns_queries_per_minute: '0',
  max_requests_per_run_per_domain: '0',
  enabled: true,
  note: '',
};

function settingsToForm(settings: RateLimitSettings): SettingsForm {
  return {
    default_requests_per_minute: String(settings.default_requests_per_minute ?? 0),
    default_burst: String(settings.default_burst ?? 0),
    default_max_concurrent: String(settings.default_max_concurrent ?? 0),
    default_dns_queries_per_minute: String(settings.default_dns_queries_per_minute ?? 0),
    default_max_requests_per_run_per_domain: String(settings.default_max_requests_per_run_per_domain ?? 0),
  };
}

function ruleToForm(rule: RateLimitRule): RuleForm {
  return {
    pattern: rule.pattern,
    requests_per_minute: String(rule.requests_per_minute),
    burst: String(rule.burst),
    max_concurrent: String(rule.max_concurrent),
    dns_queries_per_minute: String(rule.dns_queries_per_minute),
    max_requests_per_run_per_domain: String(rule.max_requests_per_run_per_domain),
    enabled: Boolean(rule.enabled),
    note: rule.note,
  };
}

function intValue(value: string): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? Math.trunc(parsed) : 0;
}

export default function RateLimitsClient() {
  const t = useTranslations('RateLimits');
  const {token, ready} = useToken();
  const [settingsForm, setSettingsForm] = useState<SettingsForm>(EMPTY_SETTINGS_FORM);
  const [rules, setRules] = useState<RateLimitRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [savingSettings, setSavingSettings] = useState(false);
  const [ruleForm, setRuleForm] = useState<RuleForm>(EMPTY_RULE_FORM);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [savingRule, setSavingRule] = useState(false);

  const refreshRules = useCallback(async () => {
    if (!token) {
      setRules([]);
      return;
    }
    try {
      const body = await apiFetch<{data: RateLimitRule[]}>('/api/v1/settings/rate-limits/rules');
      setRules(body.data ?? []);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [token]);

  const loadAll = useCallback(async () => {
    if (!token) {
      setRules([]);
      return;
    }
    setLoading(true);
    try {
      const [settings, ruleBody] = await Promise.all([
        apiFetch<RateLimitSettings>('/api/v1/settings/rate-limits'),
        apiFetch<{data: RateLimitRule[]}>('/api/v1/settings/rate-limits/rules'),
      ]);
      setSettingsForm(settingsToForm(settings));
      setRules(ruleBody.data ?? []);
      setError('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    if (!ready) return;
    void loadAll();
  }, [ready, loadAll]);

  async function saveSettings(event: React.FormEvent) {
    event.preventDefault();
    setSavingSettings(true);
    try {
      const saved = await apiFetch<RateLimitSettings>('/api/v1/settings/rate-limits', {
        method: 'PUT',
        body: JSON.stringify({
          default_requests_per_minute: intValue(settingsForm.default_requests_per_minute),
          default_burst: intValue(settingsForm.default_burst),
          default_max_concurrent: intValue(settingsForm.default_max_concurrent),
          default_dns_queries_per_minute: intValue(settingsForm.default_dns_queries_per_minute),
          default_max_requests_per_run_per_domain: intValue(settingsForm.default_max_requests_per_run_per_domain),
        }),
      });
      setSettingsForm(settingsToForm(saved));
      setError('');
      setNotice(t('saved'));
    } catch (err) {
      setNotice('');
      setError((err as Error).message);
    } finally {
      setSavingSettings(false);
    }
  }

  async function submitRule(event: React.FormEvent) {
    event.preventDefault();
    setSavingRule(true);
    try {
      const payload = {
        pattern: ruleForm.pattern,
        requests_per_minute: intValue(ruleForm.requests_per_minute),
        burst: intValue(ruleForm.burst),
        max_concurrent: intValue(ruleForm.max_concurrent),
        dns_queries_per_minute: intValue(ruleForm.dns_queries_per_minute),
        max_requests_per_run_per_domain: intValue(ruleForm.max_requests_per_run_per_domain),
        enabled: ruleForm.enabled,
        note: ruleForm.note,
      };
      if (editingRuleId) {
        await apiFetch(`/api/v1/settings/rate-limits/rules/${encodeURIComponent(editingRuleId)}`, {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        setNotice(t('updated'));
      } else {
        await apiFetch('/api/v1/settings/rate-limits/rules', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        setNotice(t('created'));
      }
      setRuleForm(EMPTY_RULE_FORM);
      setEditingRuleId(null);
      setError('');
      await refreshRules();
    } catch (err) {
      setNotice('');
      setError((err as Error).message);
    } finally {
      setSavingRule(false);
    }
  }

  function startEdit(rule: RateLimitRule) {
    setEditingRuleId(rule.id);
    setRuleForm(ruleToForm(rule));
  }

  function cancelEdit() {
    setEditingRuleId(null);
    setRuleForm(EMPTY_RULE_FORM);
  }

  async function deleteRule(id: string) {
    if (typeof window !== 'undefined' && !window.confirm(t('confirmDelete'))) return;
    try {
      await apiFetch(`/api/v1/settings/rate-limits/rules/${encodeURIComponent(id)}`, {method: 'DELETE'});
      if (editingRuleId === id) cancelEdit();
      setNotice(t('deleted'));
      setError('');
      await refreshRules();
    } catch (err) {
      setNotice('');
      setError((err as Error).message);
    }
  }

  return (
    <main style={{maxWidth: 1100, margin: '0 auto', padding: 24}}>
      <header>
        <h1>{t('title')}</h1>
      </header>

      <AppNav />

      {error && (
        <p role="alert" style={{color: '#ff9c9c'}}>
          {error}
        </p>
      )}
      {notice && (
        <p role="status" style={{color: '#9fe3a8'}}>
          {notice}
        </p>
      )}
      {ready && !token && <p>{t('tokenRequired')}</p>}
      {loading && <p>{t('loading')}</p>}

      <section style={{marginBottom: 32}}>
        <h2>{t('defaultsTitle')}</h2>
        <form onSubmit={saveSettings} style={{display: 'grid', gap: 8, maxWidth: 520}}>
          <label>
            {t('defaultRequestsPerMinute')}{' '}
            <input
              type="number"
              min={1}
              required
              value={settingsForm.default_requests_per_minute}
              onChange={(e) => setSettingsForm({...settingsForm, default_requests_per_minute: e.target.value})}
            />
          </label>
          <label>
            {t('defaultBurst')}{' '}
            <input
              type="number"
              min={1}
              required
              value={settingsForm.default_burst}
              onChange={(e) => setSettingsForm({...settingsForm, default_burst: e.target.value})}
            />
          </label>
          <label>
            {t('defaultMaxConcurrent')}{' '}
            <input
              type="number"
              min={1}
              required
              value={settingsForm.default_max_concurrent}
              onChange={(e) => setSettingsForm({...settingsForm, default_max_concurrent: e.target.value})}
            />
          </label>
          <label>
            {t('defaultDNSQueriesPerMinute')}{' '}
            <input
              type="number"
              min={0}
              required
              value={settingsForm.default_dns_queries_per_minute}
              onChange={(e) => setSettingsForm({...settingsForm, default_dns_queries_per_minute: e.target.value})}
            />
          </label>
          <label>
            {t('defaultMaxRequestsPerRunPerDomain')}{' '}
            <input
              type="number"
              min={0}
              required
              value={settingsForm.default_max_requests_per_run_per_domain}
              onChange={(e) =>
                setSettingsForm({...settingsForm, default_max_requests_per_run_per_domain: e.target.value})
              }
            />
          </label>
          <button type="submit" disabled={savingSettings || !token}>
            {t('saveDefaults')}
          </button>
        </form>
      </section>

      <section>
        <h2>{t('rulesTitle')}</h2>
        {rules.length === 0 && !loading ? (
          <p>{t('empty')}</p>
        ) : (
          <table style={{width: '100%', borderCollapse: 'collapse'}}>
            <thead>
              <tr>
                <th align="left">{t('pattern')}</th>
                <th align="left">{t('requestsPerMinute')}</th>
                <th align="left">{t('burst')}</th>
                <th align="left">{t('maxConcurrent')}</th>
                <th align="left">{t('dnsQueriesPerMinute')}</th>
                <th align="left">{t('maxRequestsPerRunPerDomain')}</th>
                <th align="left">{t('enabled')}</th>
                <th align="left">{t('note')}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <td>{rule.pattern}</td>
                  <td>{rule.requests_per_minute}</td>
                  <td>{rule.burst}</td>
                  <td>{rule.max_concurrent}</td>
                  <td>{rule.dns_queries_per_minute}</td>
                  <td>{rule.max_requests_per_run_per_domain}</td>
                  <td>{rule.enabled ? t('enabled') : '—'}</td>
                  <td>{rule.note || '—'}</td>
                  <td>
                    <button type="button" onClick={() => startEdit(rule)}>
                      {t('edit')}
                    </button>{' '}
                    <button type="button" onClick={() => deleteRule(rule.id)}>
                      {t('delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <h3>{editingRuleId ? t('updateRule') : t('addRule')}</h3>
        <form onSubmit={submitRule} style={{display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 8, maxWidth: 900}}>
          <input
            value={ruleForm.pattern}
            onChange={(e) => setRuleForm({...ruleForm, pattern: e.target.value})}
            placeholder={t('pattern')}
            aria-label={t('pattern')}
            required
          />
          <input
            type="number"
            min={1}
            required
            value={ruleForm.requests_per_minute}
            onChange={(e) => setRuleForm({...ruleForm, requests_per_minute: e.target.value})}
            placeholder={t('requestsPerMinute')}
            aria-label={t('requestsPerMinute')}
          />
          <input
            type="number"
            min={1}
            required
            value={ruleForm.burst}
            onChange={(e) => setRuleForm({...ruleForm, burst: e.target.value})}
            placeholder={t('burst')}
            aria-label={t('burst')}
          />
          <input
            type="number"
            min={1}
            required
            value={ruleForm.max_concurrent}
            onChange={(e) => setRuleForm({...ruleForm, max_concurrent: e.target.value})}
            placeholder={t('maxConcurrent')}
            aria-label={t('maxConcurrent')}
          />
          <input
            type="number"
            min={0}
            value={ruleForm.dns_queries_per_minute}
            onChange={(e) => setRuleForm({...ruleForm, dns_queries_per_minute: e.target.value})}
            placeholder={t('dnsQueriesPerMinute')}
            aria-label={t('dnsQueriesPerMinute')}
          />
          <input
            type="number"
            min={0}
            value={ruleForm.max_requests_per_run_per_domain}
            onChange={(e) => setRuleForm({...ruleForm, max_requests_per_run_per_domain: e.target.value})}
            placeholder={t('maxRequestsPerRunPerDomain')}
            aria-label={t('maxRequestsPerRunPerDomain')}
          />
          <label>
            <input
              type="checkbox"
              checked={ruleForm.enabled}
              onChange={(e) => setRuleForm({...ruleForm, enabled: e.target.checked})}
            />{' '}
            {t('enabled')}
          </label>
          <input
            value={ruleForm.note}
            onChange={(e) => setRuleForm({...ruleForm, note: e.target.value})}
            placeholder={t('note')}
            aria-label={t('note')}
          />
          <button type="submit" disabled={savingRule || !token}>
            {editingRuleId ? t('updateRule') : t('addRule')}
          </button>
          {editingRuleId && (
            <button type="button" onClick={cancelEdit}>
              {t('cancel')}
            </button>
          )}
        </form>
      </section>
    </main>
  );
}
