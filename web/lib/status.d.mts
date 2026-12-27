export type StatusDomain = 'campaign' | 'engagement' | 'run' | 'approval' | 'coverage' | 'evidence' | 'severity';
export type StatusTone = 'neutral' | 'info' | 'success' | 'warning' | 'danger' | 'critical';
export interface StatusLabel {
  label: string;
  tone: StatusTone;
  order: number;
  key: string;
  unknown: boolean;
  auditWarning?: string;
}
export declare const STATUS_DOMAINS: StatusDomain[];
export declare const STATUS_TONES: StatusTone[];
export declare const STATUS_DEFINITIONS: Record<string, Record<string, {tone: StatusTone; order: number; fallback: string}>>;
export declare function normalizeStatusValue(value: unknown): string;
export declare function statusDefinition(domain: string): Record<string, {tone: StatusTone; order: number; fallback: string}> | null;
export declare function statusValues(domain: string): string[];
export declare function statusLabel(domain: string, value: unknown, t?: (key: string) => string): StatusLabel;
export declare function sortByStatus<T>(domain: string, values: T[], direction?: 'asc' | 'desc'): T[];
export declare function contrastRatio(fg: string, bg: string): number;
