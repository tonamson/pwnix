'use client';

import {useCallback, useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import AppNav from '@/components/AppNav';
import ApprovalList from '@/components/ApprovalList';
import {apiFetch, apiPaths} from '@/lib/api';
import {useToken} from '@/lib/token';
import type {Approval, ListResponse} from '@/lib/types';

export default function ApprovalsClient() {
  const t = useTranslations('Approvals');
  const {token, ready} = useToken();
  const [statusFilter, setStatusFilter] = useState('pending');
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const statusOptions = [
    {value: 'pending', label: t('statusPending')},
    {value: 'approved', label: t('statusApproved')},
    {value: 'denied', label: t('statusDenied')},
    {value: 'expired', label: t('statusExpired')},
  ];

  const load = useCallback(async () => {
    if (!token) {
      setApprovals([]);
      return;
    }
    setLoading(true);
    try {
      const body = await apiFetch<ListResponse<Approval>>(apiPaths.approvals(statusFilter));
      setApprovals(body.data ?? []);
      setError('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token, statusFilter]);

  useEffect(() => {
    if (!ready) return;
    void load();
  }, [ready, load]);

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
      {ready && !token && <p>{t('tokenRequired')}</p>}

      <label>
        {t('statusFilter')}{' '}
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
          {statusOptions.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      </label>

      {loading && <p>{t('loading')}</p>}

      {!loading && (
        <div style={{marginTop: 16}}>
          <ApprovalList approvals={approvals} onDecided={load} showRunLink />
        </div>
      )}
    </main>
  );
}
