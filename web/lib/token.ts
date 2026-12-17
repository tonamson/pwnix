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
    setTokenState(getToken());
    setReady(true);
    const onToken = (event: Event) => {
      const detail = (event as CustomEvent<string>).detail;
      setTokenState(typeof detail === 'string' ? detail : getToken());
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === TOKEN_STORAGE_KEY) {
        setTokenState(event.newValue ?? '');
      }
    };
    window.addEventListener(TOKEN_EVENT, onToken);
    window.addEventListener('storage', onStorage);
    return () => {
      window.removeEventListener(TOKEN_EVENT, onToken);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const saveToken = useCallback((value: string) => setToken(value), []);
  const clear = useCallback(() => setToken(''), []);

  return {token, ready, saveToken, clearToken: clear};
}
