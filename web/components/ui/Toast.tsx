'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {createPortal} from 'react-dom';
import {useTranslations} from 'next-intl';
import {cn} from '@/lib/cn';

export type ToastTone = 'info' | 'success' | 'warning' | 'danger';

export interface ToastOptions {
  title?: string;
  description?: string;
  tone?: ToastTone;
  duration?: number;
}

export interface ToastItem extends ToastOptions {
  id: string;
  tone: ToastTone;
}

export type ToastInput = string | ToastOptions;

interface ToastContextValue {
  toast: (input: ToastInput) => string;
  dismiss: (id: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

const TONE_CLASS: Record<ToastTone, string> = {
  info: 'border-primary/40 bg-surface text-text',
  success: 'border-success/40 bg-surface text-text',
  warning: 'border-warning/40 bg-surface text-text',
  danger: 'border-danger/40 bg-surface text-text',
};

const ACCENT_CLASS: Record<ToastTone, string> = {
  info: 'bg-primary',
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-danger',
};

export function ToastProvider({children}: {children: ReactNode}) {
  const t = useTranslations('Common');
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [mounted, setMounted] = useState(false);
  const counterRef = useRef(0);
  const timersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  useEffect(() => {
    setMounted(true);
    const timers = timersRef.current;
    return () => {
      for (const timer of timers.values()) clearTimeout(timer);
      timers.clear();
    };
  }, []);

  const dismiss = useCallback((id: string) => {
    const timer = timersRef.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timersRef.current.delete(id);
    }
    setToasts((current) => current.filter((item) => item.id !== id));
  }, []);

  const toast = useCallback(
    (input: ToastInput): string => {
      counterRef.current += 1;
      const id = `toast-${Date.now()}-${counterRef.current}`;
      const options: ToastOptions = typeof input === 'string' ? {title: input} : input;
      const item: ToastItem = {
        id,
        title: options.title,
        description: options.description,
        tone: options.tone ?? 'info',
        duration: options.duration,
      };
      setToasts((current) => [...current, item]);
      const duration = options.duration ?? 5000;
      if (duration > 0) {
        const timer = setTimeout(() => dismiss(id), duration);
        timersRef.current.set(id, timer);
      }
      return id;
    },
    [dismiss],
  );

  const region = (
    <div
      aria-live="polite"
      aria-atomic="false"
      className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
    >
      {toasts.map((item) => (
        <div
          key={item.id}
          role={item.tone === 'danger' ? 'alert' : 'status'}
          className={cn(
            'pointer-events-auto relative flex items-start gap-3 overflow-hidden rounded-none border p-3 pl-4 shadow-none',
            TONE_CLASS[item.tone],
          )}
        >
          <span
            aria-hidden="true"
            className={cn('absolute inset-y-0 left-0 w-1', ACCENT_CLASS[item.tone])}
          />
          <div className="min-w-0 flex-1">
            {item.title ? <div className="text-sm font-semibold text-text">{item.title}</div> : null}
            {item.description ? (
              <div className="mt-0.5 break-words text-xs text-muted">{item.description}</div>
            ) : null}
          </div>
          <button
            type="button"
            aria-label={t('dismissNotification')}
            onClick={() => dismiss(item.id)}
            className="rounded-none px-1 text-sm leading-none text-muted hover:text-text focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <span aria-hidden="true">×</span>
          </button>
        </div>
      ))}
    </div>
  );

  return (
    <ToastContext.Provider value={{toast, dismiss}}>
      {children}
      {mounted ? createPortal(region, document.body) : null}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used inside <ToastProvider>');
  }
  return context;
}

export default ToastProvider;
