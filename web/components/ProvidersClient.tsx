'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import AppNav from '@/components/AppNav';
import {apiFetch} from '@/lib/api';
import {useToken} from '@/lib/token';

type Provider = {
  id: string;
  name: string;
  protocol: string;
  base_url: string;
  default_model: string;
  api_key_set: boolean;
  api_key_masked: string;
};

const EMPTY_FORM = {name: '', protocol: 'anthropic_messages', base_url: '', api_key: '', default_model: ''};

export default function ProvidersClient() {
  const t = useTranslations('Providers');
  const {token, ready} = useToken();
  const [providers, setProviders] = useState<Provider[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);

  const refresh = useCallback(async () => {
    if (!token) {
      setProviders([]);
      return;
    }
    setLoading(true);
    try {
      const body = await apiFetch<{data: Provider[]}>('/api/v1/providers');
      setProviders(body.data ?? []);
      setError('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    if (!ready) return;
    void refresh();
  }, [ready, refresh]);

  async function createProvider(event: React.FormEvent) {
    event.preventDefault();
    try {
      await apiFetch('/api/v1/providers', {method: 'POST', body: JSON.stringify(form)});
      setForm({...EMPTY_FORM, protocol: form.protocol});
      setError('');
      setNotice(t('created'));
      await refresh();
    } catch (err) {
      setNotice('');
      setError((err as Error).message);
    }
  }

  async function testProvider(id: string) {
    try {
      await apiFetch(`/api/v1/providers/${encodeURIComponent(id)}/test`, {method: 'POST'});
      setError('');
      setNotice(t('testOk'));
    } catch (err) {
      setNotice('');
      setError((err as Error).message);
    }
  }

  async function deleteProvider(id: string) {
    try {
      await apiFetch(`/api/v1/providers/${encodeURIComponent(id)}`, {method: 'DELETE'});
      setNotice('');
      await refresh();
    } catch (err) {
      setNotice('');
      setError((err as Error).message);
    }
  }

  return (
    <main style={{maxWidth: 900, margin: '0 auto', padding: 24}}>
      <header style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center'}}>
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
      {loading && <p>{t('loading')}</p>}

      <form onSubmit={createProvider} style={{display: 'grid', gap: 8, marginBottom: 24}}>
        <input value={form.name} onChange={(e) => setForm({...form, name: e.target.value})} placeholder={t('name')} required />
        <select value={form.protocol} onChange={(e) => setForm({...form, protocol: e.target.value})}>
          <option value="anthropic_messages">anthropic_messages (Claude)</option>
          <option value="openai_responses">openai_responses (Codex wire)</option>
          <option value="openai_chat">openai_chat (OpenAI-compatible)</option>
        </select>
        <input value={form.base_url} onChange={(e) => setForm({...form, base_url: e.target.value})} placeholder={`${t('baseURL')} (https://api.anthropic.com/v1)`} required />
        <input type="password" value={form.api_key} onChange={(e) => setForm({...form, api_key: e.target.value})} placeholder={t('apiKey')} />
        <input value={form.default_model} onChange={(e) => setForm({...form, default_model: e.target.value})} placeholder={t('defaultModel')} />
        <button type="submit" disabled={!token}>
          {t('create')}
        </button>
      </form>

      {providers.length === 0 ? (
        <p>{t('empty')}</p>
      ) : (
        <table style={{width: '100%', borderCollapse: 'collapse'}}>
          <thead>
            <tr>
              <th align="left">{t('name')}</th>
              <th align="left">{t('protocol')}</th>
              <th align="left">{t('baseURL')}</th>
              <th align="left">{t('apiKey')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {providers.map((p) => (
              <tr key={p.id}>
                <td>{p.name}</td>
                <td>{p.protocol}</td>
                <td>{p.base_url}</td>
                <td>{p.api_key_set ? p.api_key_masked : '-'}</td>
                <td>
                  <button type="button" onClick={() => testProvider(p.id)}>
                    {t('test')}
                  </button>{' '}
                  <button type="button" onClick={() => deleteProvider(p.id)}>
                    {t('delete')}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </main>
  );
}
