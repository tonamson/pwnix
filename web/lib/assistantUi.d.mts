import type {
  AssistantAction,
  AssistantActionSummary,
  AssistantCitation,
  AssistantMessage,
  AssistantParsedContent,
} from '@/lib/types';

export const ASSISTANT_ACTION_STATUSES: string[];
export const ASSISTANT_PENDING_STATUSES: string[];
export const ASSISTANT_EVENT_KINDS: string[];
export const ASSISTANT_ACTION_TITLE_KEYS: Record<string, string>;
export const ASSISTANT_STATUS_LABEL_KEYS: Record<string, string>;
export const ASSISTANT_CONSEQUENCE_KEYS: string[];
export const ASSISTANT_FIELD_LABEL_KEYS: Record<string, string>;
export const ASSISTANT_ACTION_ERROR_KEYS: Record<string, string>;

export function asRecord(value: unknown): Record<string, unknown> | null;

export function isSafeAssistantHref(value: unknown): boolean;

export function assistantFieldLabel(key: string): {key: string; values: Record<string, string>} | null;

export function assistantActionTitleKey(actionType: string): string;

export function assistantStatusKey(status: string): string;

export function assistantConsequenceKey(consequence: string): string;

export function assistantActionErrorKey(code: string): string;

export function parseAssistantContent(value: unknown): AssistantParsedContent & {invalid: boolean};

export function parseAssistantSummary(value: unknown): AssistantActionSummary;
export type AssistantActionCardUiState = {
  actionId: string;
  review: boolean;
  rejecting: boolean;
  reason: string;
  busy: boolean;
  error: string;
};

export function assistantActionCardRefresh(
  state: AssistantActionCardUiState | null,
  nextActionId: string,
): AssistantActionCardUiState;

export function isCurrentAssistantRequest(
  requestId: number,
  latestRequestId: number,
  threadId: string,
  activeThreadId: string,
): boolean;

export function isActiveAssistantThread(threadId: string, activeThreadId: string): boolean;

export function assistantTextLength(value: string): number;

export function canConfirmAssistantAction(
  action: AssistantAction | null | undefined,
  summary: AssistantActionSummary | null | undefined,
  busy?: boolean,
): boolean;


export function parseAssistantAction(value: unknown): AssistantAction | null;

export function mergeAssistantActionResult(
  action: unknown,
  result: unknown,
): AssistantAction | null;

export function orderAssistantActions(values: unknown[]): AssistantAction[];

export function assistantPendingCount(values: unknown[]): number;

export function assistantResultLinks(action: unknown): Array<{href: string; label: string}>;

export function parseAssistantEventKind(data: string): string;

export function isAssistantEventKind(kind: string): boolean;

export function optimisticAssistantMessage(input?: {
  threadId?: string;
  text?: string;
  id?: string;
  now?: string;
}): AssistantMessage;

export type {AssistantCitation};
