'use client';

import {useTranslations} from 'next-intl';
import {useUiMode} from './use-ui-mode';

function ModeIcon({simple}: {simple: boolean}) {
  const common = {
    className: 'h-4 w-4 shrink-0',
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.8,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true,
  };
  // Simple view: a single tidy line. Advanced view: the full set of controls.
  if (simple) {
    return (
      <svg {...common}>
        <path d="M4 7h16M4 12h10M4 17h7" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path d="M4 6h16M4 12h16M4 18h16" />
      <circle cx="9" cy="6" r="1.6" fill="currentColor" stroke="none" />
      <circle cx="15" cy="12" r="1.6" fill="currentColor" stroke="none" />
      <circle cx="8" cy="18" r="1.6" fill="currentColor" stroke="none" />
    </svg>
  );
}

export default function ModeToggle() {
  const t = useTranslations('Shell');
  const [mode, setMode] = useUiMode();
  const simple = mode === 'simple';
  const currentLabel = simple ? t('modeSimple') : t('modeAdvanced');
  const nextLabel = simple ? t('modeAdvanced') : t('modeSimple');
  const label = t('modeSwitchTo', {mode: nextLabel});

  return (
    <button
      type="button"
      onClick={() => setMode(simple ? 'advanced' : 'simple')}
      aria-label={label}
      title={label}
      className="inline-flex h-9 items-center gap-2 rounded-card border border-border bg-surface px-2.5 text-sm text-text transition-colors hover:bg-surface-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <ModeIcon simple={simple} />
      <span className="hidden sm:inline">{currentLabel}</span>
    </button>
  );
}
