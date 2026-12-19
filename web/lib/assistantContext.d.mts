export type AssistantContextValues = Record<string, string>;

export type AssistantContextDetection = {
  pagePath: string;
  pageKey: string;
  context: AssistantContextValues;
  suggestionKeys: string[];
};

export type DetectAssistantContextInput = {
  pathname?: string;
  search?: string | URLSearchParams | Record<string, string | number | boolean | null | undefined>;
  locale?: string;
};

export const ASSISTANT_CONTEXT_KEYS: string[];

export function detectAssistantContext(input?: DetectAssistantContextInput): AssistantContextDetection;

export function assistantContextLabelKey(pageKey: string): string;
