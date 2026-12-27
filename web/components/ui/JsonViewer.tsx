'use client';

import {useState} from 'react';
import {useTranslations} from 'next-intl';
import {Button} from './Button';

export interface JsonViewerProps {
  value: unknown;
  title?: string;
  maxHeight?: string;
  className?: string;
}

function formatJson(value: unknown): string {
  if (typeof value === 'string') {
    try {
      return JSON.stringify(JSON.parse(value), null, 2);
    } catch {
      return value;
    }
  }
  try {
    return JSON.stringify(value ?? null, null, 2);
  } catch {
    return String(value ?? '');
  }
}

export function JsonViewer({value, title, maxHeight = '20rem', className}: JsonViewerProps) {
  const t = useTranslations('Common');
  const [copied, setCopied] = useState(false);
  const text = formatJson(value);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }
  return (
    <div data-testid="json-viewer" className={className}>
      <div className="flex items-center justify-between gap-2 border border-b-0 border-border bg-surface-2 px-3 py-2">
        <span className="font-mono text-xs uppercase tracking-wider text-muted">
          {title ?? t('showJson')}
        </span>
        <Button type="button" size="sm" variant="secondary" onClick={() => void copy()}>
          {copied ? t('copied') : t('copy')}
        </Button>
      </div>
      <pre
        tabIndex={0}
        className="overflow-auto border border-border bg-bg p-3 font-mono text-xs text-text"
        style={{maxHeight}}
      >
        <code>{text}</code>
      </pre>
    </div>
  );
}

export default JsonViewer;
