'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useState,
  type HTMLAttributes,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import {cn} from '@/lib/cn';
import {sanitizeTabId} from '@/lib/tabs.mjs';

type TabsContextValue = {
  value: string;
  setValue: (value: string) => void;
  selectDefault: (candidate: string) => void;
  isControlled: boolean;
  baseId: string;
};

const TabsContext = createContext<TabsContextValue | null>(null);

function useTabsContext(component: string): TabsContextValue {
  const context = useContext(TabsContext);
  if (!context) {
    throw new Error(`${component} must be used inside <Tabs>`);
  }
  return context;
}

export interface TabsProps {
  value?: string;
  defaultValue?: string;
  onValueChange?: (value: string) => void;
  className?: string;
  children?: ReactNode;
}

export function Tabs({value, defaultValue, onValueChange, className, children}: TabsProps) {
  const rawBaseId = useId();
  const baseId = sanitizeTabId(rawBaseId);
  const isControlled = value !== undefined;
  const [internalValue, setInternalValue] = useState<string | undefined>(defaultValue);
  const currentValue = isControlled ? value : (internalValue ?? '');

  const setValue = useCallback(
    (next: string) => {
      if (!isControlled) setInternalValue(next);
      onValueChange?.(next);
    },
    [isControlled, onValueChange],
  );

  // First mounted trigger claims selection when neither value nor defaultValue
  // was provided (uncontrolled with no explicit default).
  const selectDefault = useCallback((candidate: string) => {
    setInternalValue((current) => (current === undefined ? candidate : current));
  }, []);

  const context = useMemo<TabsContextValue>(
    () => ({value: currentValue, setValue, selectDefault, isControlled, baseId}),
    [currentValue, setValue, selectDefault, isControlled, baseId],
  );

  return (
    <TabsContext.Provider value={context}>
      <div className={className}>{children}</div>
    </TabsContext.Provider>
  );
}

export function TabsList({className, children, onKeyDown, ...rest}: HTMLAttributes<HTMLDivElement>) {
  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    onKeyDown?.(event);
    if (event.defaultPrevented) return;
    const keys = ['ArrowRight', 'ArrowLeft', 'Home', 'End'];
    if (!keys.includes(event.key)) return;
    const tabs = Array.from(
      event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]:not(:disabled)'),
    );
    if (tabs.length === 0) return;
    const currentIndex = tabs.indexOf(document.activeElement as HTMLButtonElement);
    let nextIndex: number;
    if (event.key === 'Home') nextIndex = 0;
    else if (event.key === 'End') nextIndex = tabs.length - 1;
    else if (currentIndex === -1) nextIndex = event.key === 'ArrowLeft' ? tabs.length - 1 : 0;
    else if (event.key === 'ArrowRight') nextIndex = (currentIndex + 1) % tabs.length;
    else nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
    event.preventDefault();
    tabs[nextIndex]?.focus();
    tabs[nextIndex]?.click();
  }

  return (
    <div
      role="tablist"
      aria-orientation="horizontal"
      className={cn(
        'inline-flex max-w-full flex-wrap items-center gap-1 rounded-none border border-border bg-surface-2 p-1',
        className,
      )}
      onKeyDown={handleKeyDown}
      {...rest}
    >
      {children}
    </div>
  );
}

export interface TabsTriggerProps extends Omit<HTMLAttributes<HTMLButtonElement>, 'value'> {
  value: string;
  disabled?: boolean;
}

export function TabsTrigger({value, disabled, className, children, onClick, ...rest}: TabsTriggerProps) {
  const context = useTabsContext('TabsTrigger');
  const {isControlled, selectDefault} = context;
  const selected = context.value === value;
  const valueId = sanitizeTabId(value);

  useEffect(() => {
    if (!isControlled) selectDefault(value);
  }, [isControlled, selectDefault, value]);

  return (
    <button
      type="button"
      role="tab"
      id={`${context.baseId}-tab-${valueId}`}
      aria-controls={`${context.baseId}-panel-${valueId}`}
      aria-selected={selected}
      tabIndex={selected ? 0 : -1}
      data-state={selected ? 'active' : 'inactive'}
      disabled={disabled}
      onClick={(event) => {
        onClick?.(event);
        if (!event.defaultPrevented) context.setValue(value);
      }}
      className={cn(
        'inline-flex items-center justify-center rounded-none px-3 py-1.5 font-mono text-sm font-medium uppercase tracking-wider transition-colors',
        'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
        'disabled:pointer-events-none disabled:opacity-50',
        selected ? 'bg-surface text-primary border-b-2 border-primary' : 'text-muted hover:text-text',
        className,
      )}
      {...rest}
    >
      {children}
    </button>
  );
}

export interface TabsContentProps extends HTMLAttributes<HTMLDivElement> {
  value: string;
  forceMount?: boolean;
}

export function TabsContent({value, forceMount = false, className, children, ...rest}: TabsContentProps) {
  const context = useTabsContext('TabsContent');
  const selected = context.value === value;
  const valueId = sanitizeTabId(value);
  if (!selected && !forceMount) return null;
  return (
    <div
      role="tabpanel"
      id={`${context.baseId}-panel-${valueId}`}
      aria-labelledby={`${context.baseId}-tab-${valueId}`}
      hidden={!selected}
      tabIndex={0}
      className={cn('mt-4 focus-visible:outline-none', className)}
      {...rest}
    >
      {children}
    </div>
  );
}

export default Tabs;
