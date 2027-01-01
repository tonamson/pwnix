export type StreamProgress = {
  status: 'streaming' | 'done' | 'error';
  answer: string;
  thinking: string;
  toolActivity: string[];
  requestMessageId: string;
  version: number;
};

export function parseStreamProgress(data: string): StreamProgress | null;

export function streamPhaseKey(progress: StreamProgress): string;

export function formatToolName(name: string): string;

export const STREAM_STATUSES: string[];
