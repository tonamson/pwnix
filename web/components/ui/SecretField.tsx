'use client';

import {useTranslations} from 'next-intl';
import {Button} from './Button';

export type SecretFieldState = 'unset' | 'set' | 'replace' | 'clear';

export type SecretFieldProps = {
  state: SecretFieldState;
  masked: string;
  onReplace?: () => void;
  onClear?: () => void;
  lastUpdated?: string;
  testId?: string;
  hideLabel?: boolean;
};

// Write-only secret presentation: never accepts a plaintext value prop.
export default function SecretField({state, masked, onReplace, onClear, lastUpdated, testId, hideLabel = false}: SecretFieldProps) {
  const t = useTranslations('Common');
  const label = state === 'unset' ? t('secretUnset') : state === 'set' ? t('secretSet') : state === 'replace' ? t('secretReplace') : t('secretClear');
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs" data-secret-state={state} data-testid={testId}>
      <code className="rounded-none border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-xs" data-testid="credential-secret-masked">
        {masked}
      </code>
      {hideLabel ? null : <span className="text-muted">{label}</span>}
      {lastUpdated ? <span className="text-muted">{lastUpdated}</span> : null}
      {onReplace ? (
        <Button type="button" variant="secondary" size="sm" onClick={onReplace}>
          {t('secretReplace')}
        </Button>
      ) : null}
      {onClear ? (
        <Button type="button" variant="ghost" size="sm" onClick={onClear}>
          {t('secretClear')}
        </Button>
      ) : null}
    </div>
  );
}
