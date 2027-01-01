'use client';

import {useEffect, useState} from 'react';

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

let bootstrapPromise: Promise<string> | null = null;

// bootstrapToken silently loads the local single-operator token from the API
// base. With no dev token set it refreshes once per mount so a stale stored
// token recovers without user action; when the request fails, the stored token
// (if any) keeps working. Cross-site bootstrap is rejected by the server. When
// NEXT_PUBLIC_DEV_TOKEN is compiled in (local dev only), any existing stored
// token wins and no bootstrap request is made, so a rotated dev token needs
// rt_token cleared to take effect.
export function bootstrapToken(): Promise<string> {
  if (typeof window === 'undefined' || typeof fetch !== 'function') {
    return Promise.resolve(getToken());
  }
  if (bootstrapPromise) return bootstrapPromise;

  const existing = getToken();
  // Dev convenience (LOCAL ONLY): a separate-port dev UI (next dev on :3100) is
  // cross-origin to the API, so same-origin token bootstrap can never succeed.
  // Seed the operator token from NEXT_PUBLIC_DEV_TOKEN (set in web/.env, which is
  // git-ignored). This value is compiled into the local client bundle — never
  // set it for a deployed build.
  // When it is set it IS the credential, so bootstrap is never requested: it
  // would only return its by-design 403 as console noise. A stored token wins.
  const devToken = (process.env.NEXT_PUBLIC_DEV_TOKEN ?? '').trim();
  if (devToken) {
    if (!existing) setToken(devToken);
    return Promise.resolve(existing || devToken);
  }
  bootstrapPromise = fetch(
    `${process.env.NEXT_PUBLIC_API_BASE ?? ''}/api/v1/auth/bootstrap`,
    {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {Accept: 'application/json'},
    },
  )
    .then(async (response) => {
      if (!response.ok) return existing;
      const payload: unknown = await response.json().catch(() => null);
      const token =
        typeof payload === 'object' &&
        payload !== null &&
        typeof (payload as {token?: unknown}).token === 'string'
          ? ((payload as {token: string}).token).trim()
          : '';
      if (!token) return existing;
      setToken(token);
      return token;
    })
    .catch(() => existing)
    .finally(() => {
      bootstrapPromise = null;
    });

  return bootstrapPromise;
}

export interface UseTokenResult {
  token: string;
  ready: boolean;
}

export function useToken(): UseTokenResult {
  const [token, setTokenState] = useState('');
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let active = true;

    const onToken = (event: Event) => {
      const detail = (event as CustomEvent<string>).detail;
      setTokenState(typeof detail === 'string' ? detail : getToken());
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === TOKEN_STORAGE_KEY) setTokenState(getToken());
    };

    window.addEventListener(TOKEN_EVENT, onToken);
    window.addEventListener('storage', onStorage);

    // Show any stored token immediately, then refresh it from the local API.
    const stored = getToken();
    setTokenState(stored);
    if (stored) setReady(true);
    void bootstrapToken().then((bootstrapped) => {
      if (!active) return;
      setTokenState(bootstrapped || getToken());
      setReady(true);
    });

    return () => {
      active = false;
      window.removeEventListener(TOKEN_EVENT, onToken);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  return {token, ready};
}
