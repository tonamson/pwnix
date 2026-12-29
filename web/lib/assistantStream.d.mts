export type StreamProgress = {
  status: 'streaming' | 'done' | 'error';
  answer: string;
  thinking: string;
  requestMessageId: string;
  version: number;
};

export function parseStreamProgress(data: string): StreamProgress | null;

export const STREAM_STATUSES: string[];
