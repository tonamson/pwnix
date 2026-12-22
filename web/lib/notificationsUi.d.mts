export const NOTIFICATION_SEVERITIES: string[];
export const NOTIFICATION_EVENTS: string[];
export const DEFAULT_NOTIFY_ON: string[];
export const MAX_CHAT_IDS: number;
export const MAX_ENGAGEMENT_FILTER: number;
export const MAX_ENGAGEMENT_FILTER_ENTRY: number;
export const MAX_TOKEN_LENGTH: number;
export const NOTIFICATION_SEVERITY_LABEL_KEYS: Record<string, string>;
export const NOTIFICATION_EVENT_LABEL_KEYS: Record<string, string>;
export const NOTIFICATION_STATUS_LABEL_KEYS: Record<string, string>;

export function notificationSeverityLabelKey(value: string | null | undefined): string;
export function notificationEventLabelKey(value: string | null | undefined): string;
export function notificationStatusLabelKey(value: string | null | undefined): string;
export function parseJSONValue(raw: unknown): unknown;
export function parseJSONStringArray(raw: unknown): string[];
export function parseChatIDsJSON(raw: unknown): number[];
export function channelChatIDsCount(channel: {chat_ids_json?: string} | null | undefined): number;
export function formatChatIDsForForm(channel: {chat_ids_json?: string} | null | undefined): string;
export function parseChatIDsInput(
  text: string | null | undefined,
): {ok: true; ids: number[]} | {ok: false; errorKey: string};
export function parseStringListInput(text: string | null | undefined): string[];
export function sanitizeErrorText(text: unknown, maxLength?: number): string;
export function maskedTokenText(
  channel: {token_set?: boolean; token_masked?: string} | null | undefined,
): string;
export type NotificationFormValues = {
  name: string;
  bot_token: string;
  chat_ids_text: string;
  min_severity: string;
  notify_on: string[];
  engagement_filter_text: string;
  enabled: boolean;
};
export type NotificationChannelPayload = {
  name: string;
  kind: string;
  bot_token?: string;
  chat_ids: number[];
  enabled: boolean;
  min_severity: string;
  notify_on: string[];
  engagement_filter: string[];
};
export function validateNotificationForm(
  form: Partial<NotificationFormValues> | null | undefined,
  mode?: 'create' | 'edit',
):
  | {ok: true; errors: Record<string, string>; payload: NotificationChannelPayload}
  | {ok: false; errors: Record<string, string>; payload: null};
