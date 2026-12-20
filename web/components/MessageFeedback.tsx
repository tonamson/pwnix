'use client';

import {useEffect, useState} from 'react';
import {useTranslations} from 'next-intl';
import {setChatMessageFeedback} from '@/lib/api';
import type {ChatFeedbackRating} from '@/lib/types';
import {Button} from '@/components/ui';

type MessageFeedbackProps = {
  kind: 'supervisor' | 'assistant';
  threadId: string;
  messageId: string;
  rating?: ChatFeedbackRating;
};

function ThumbIcon({down}: {down?: boolean}) {
  return (
    <svg
      aria-hidden="true"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`size-4 ${down ? 'rotate-180' : ''}`}
    >
      <path d="M7 10v11H4a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1h3Zm0 0 4-7a2 2 0 0 1 3 2l-1 5h6a2 2 0 0 1 2 2.3l-1.4 7A2 2 0 0 1 17.6 21H7" />
    </svg>
  );
}

// Thumbs up/down under an assistant reply. Ratings are training feedback
// (chat trajectory rewards); the update is optimistic and rolls back when
// the save fails. Pressing the active thumb clears the rating.
export default function MessageFeedback({kind, threadId, messageId, rating = 0}: MessageFeedbackProps) {
  const t = useTranslations('ChatFeedback');
  const [override, setOverride] = useState<ChatFeedbackRating | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  // A refreshed server rating replaces any local value.
  useEffect(() => setOverride(null), [rating]);

  const current = override ?? rating;

  async function rate(value: 1 | -1) {
    if (saving) return;
    const previous = current;
    const next: ChatFeedbackRating = previous === value ? 0 : value;
    setOverride(next);
    setError('');
    setSaving(true);
    try {
      await setChatMessageFeedback(kind, threadId, messageId, next);
    } catch {
      setOverride(previous);
      setError(t('saveError'));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div role="group" aria-label={t('groupLabel')} className="flex items-center gap-1 px-1">
      {([1, -1] as const).map((value) => {
        const label = t(value === 1 ? 'thumbsUp' : 'thumbsDown');
        const pressed = current === value;
        return (
          <Button
            key={value}
            variant="ghost"
            size="sm"
            aria-label={label}
            title={label}
            aria-pressed={pressed}
            disabled={saving}
            onClick={() => void rate(value)}
            className={`h-7 px-1.5 ${pressed ? (value === 1 ? 'text-success' : 'text-danger') : 'text-muted'}`}
          >
            <ThumbIcon down={value === -1} />
          </Button>
        );
      })}
      {error ? (
        <span role="alert" className="text-[11px] text-danger">
          {error}
        </span>
      ) : null}
    </div>
  );
}
