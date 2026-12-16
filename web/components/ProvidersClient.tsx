'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';

type Provider = {
  id: string;
  name: string;
  protocol: string;
  base_url: string;
  default_model: string;
  api_key_set: boolean;
  api_key_masked: string;
};

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? '';

export default function ProvidersClient() {
  const t = useTranslations('Providers');
  const nav = useTranslations('Nav');
  const locale = useLocale();
  const otherLocale = locale === 'en' ? 'vi' : 'en';
  const [token, setToken] = useState('');
  const [tokenInput, setTokenInput] = useState('');
  const [providers, setProviders] = useState<Provider[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState({name: '', protocol: 'anthropic_messages', base_url: '', api_key: '', default_model: ''});

  async function api(path: string, init: RequestInit = {}) {
    const res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? {Authorization: `Bearer ${token}`} : {}),
        ...(init.headers ?? {}),
      },
    });
    if (!res.ok) {
      let msg = t('error');
      try {
        const body = await res.json();
        msg = body?.error?.message ?? msg;
      } catch {
        // keep default message
      }
      throw new Error(msg);
    }
    if (res.status === 204) return null;
    return res.json();
  }

  async function refresh() {
    if (!token) return;
    setLoading(true);
    try {
      const body = await api('/api/v1/providers');
      setProviders(body.data ?? []);
      setError('');
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const saved = window.localStorage.getItem('rt_token');
    if (saved) {
      setToken(saved);
      setTokenInput(saved);
    }
  }, []);

  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  function saveToken(e: React.FormEvent) {
    e.preventDefault();
    window.localStorage.setItem('rt_token', tokenInput);
    setToken(tokenInput);
  }

  async function createProvider(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api('/api/v1/providers', {method: 'POST', body: JSON.stringify(form)});
      setForm({name: '', protocol: form.protocol, base_url: '', api_key: '', default_model: ''});
      setError('');
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function testProvider(id: string) {
    try {
      await api(`/api/v1/providers/${id}/test`, {method: 'POST'});
      setError(t('testOk'));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function deleteProvider(id: string) {
    try {
      await api(`/api/v1/providers/${id}`, {method: 'DELETE'});
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <main style={{maxWidth: 900, margin: '0 auto', padding: 24}}>
      <header style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center'}}>
        <h1>{t('title')}</h1>
        <nav>
          <span>{nav('providers')}</span> · <a style={{color: '#9cc2ff'}} href={`/${otherLocale}/providers`}>{nav('language')}: {otherLocale.toUpperCase()}</a>
        </nav>
      </header>

      <form onSubmit={saveToken} style={{display: 'flex', gap: 8, marginBottom: 16}}>
        <input value={tokenInput} onChange={(e) => setTokenInput(e.target.value)} placeholder={t('token')} style={{flex: 1}} />
        <button type="submit">{t('saveToken')}</button>
      </form>

      {error && <p style={{color: '#ff9c9c'}}>{error}</p>}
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
        <button type="submit">{t('create')}</button>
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
                  <button type="button" onClick={() => testProvider(p.id)}>{t('test')}</button>{' '}
                  <button type="button" onClick={() => deleteProvider(p.id)}>{t('delete')}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </main>
  );
}
