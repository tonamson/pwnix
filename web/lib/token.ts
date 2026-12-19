'use client';

import {useCallback, useEffect, useState} from 'react';

export const TOKEN_STORAGE_KEY = 'rt_token';
const TOKEN_EVENT = 'rt-token-changed';

export function getToken(): string {
  if (typeof window === 'undefined') return '';
  try {
    return window.localStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

export function setToken(token: string): void {
  if (typeof window === 'undefined') return;
  const normalized = token.trim();
  try {
    if (normalized) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, normalized);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // localStorage may be unavailable (private mode); still notify listeners.
  }
  window.dispatchEvent(new CustomEvent<string>(TOKEN_EVENT, {detail: normalized}));
}

export function clearToken(): void {
  setToken('');
}

let bootstrapPromise: Promise<string> | null = null;

// bootstrapToken auto-loads the local single-operator token from the same
// origin API so first-run setup needs no manual token entry. Existing stored
// tokens keep working; cross-site bootstrap is rejected by the server.
export function bootstrapToken(): Promise<string> {
  const existing = getToken();
  if (existing) return Promise.resolve(existing);
  if (typeof window === 'undefined' || typeof fetch !== 'function') return Promise.resolve('');
  if (!bootstrapPromise) {
    const apiBase = process.env.NEXT_PUBLIC_API_BASE ?? '';
    bootstrapPromise = fetch(`${apiBase}/api/v1/auth/bootstrap`, {
      method: 'POST',
      headers: {Accept: 'application/json'},
      credentials: 'same-origin',
      cache: 'no-store',
    })
      .then(async (response) => {
        if (!response.ok) return '';
        const body = (await response.json().catch(() => null)) as {token?: unknown} | null;
        const token = body && typeof body.token === 'string' ? body.token.trim() : '';
        if (token) setToken(token);
        return token;
      })
      .catch(() => '')
      .finally(() => {
        bootstrapPromise = null;
      });
  }
  return bootstrapPromise;
}

export interface UseTokenResult {
  token: string;
  ready: boolean;
  saveToken: (token: string) => void;
  clearToken: () => void;
}

export function useToken(): UseTokenResult {
  const [token, setTokenState] = useState('');
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let active = true;
    const onToken = (event: Event) => {
      const detail = (event as CustomEvent<string>).detail;
      if (active) setTokenState(typeof detail === 'string' ? detail : getToken());
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === TOKEN_STORAGE_KEY && active) {
        setTokenState(event.newValue ?? '');
      }
    };
    window.addEventListener(TOKEN_EVENT, onToken);
    window.addEventListener('storage', onStorage);

    const initial = getToken();
    if (initial) {
      setTokenState(initial);
      setReady(true);
    } else {
      void bootstrapToken().then((bootstrapped) => {
        if (!active) return;
        setTokenState(bootstrapped || getToken());
        setReady(true);
      });
    }

    return () => {
      active = false;
      window.removeEventListener(TOKEN_EVENT, onToken);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const saveToken = useCallback((value: string) => setToken(value), []);
  const clear = useCallback(() => setToken(''), []);

  return {token, ready, saveToken, clearToken: clear};
}
