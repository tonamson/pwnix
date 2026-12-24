export function formatBytes(value: number | null | undefined, locale?: string): string;
export function formatPercent(
  used: number | null | undefined,
  total: number | null | undefined,
): string;
export function formatCount(value: number | string | null | undefined, locale?: string): string;

export const RETENTION_DAY_MAX: number;
export const RETENTION_KEEP_MAX: number;

export type RetentionDraft = {
  artifacts_orphan_days: string | number;
  backup_keep_count: string | number;
  backup_max_age_days: string | number;
  logs_max_age_days: string | number;
  kb_pending_days: string | number;
  report_days: string | number;
  schedule_enabled: boolean;
};

export type RetentionFieldError = 'fieldInvalidDays' | 'fieldInvalidKeep';

export type RetentionValidationResult =
  | {
      ok: true;
      errors: Record<string, never>;
      payload: {
        artifacts_orphan_days: number;
        backup_keep_count: number;
        backup_max_age_days: number;
        logs_max_age_days: number;
        kb_pending_days: number;
        report_days: number;
        schedule_enabled: boolean;
      };
    }
  | {
      ok: false;
      errors: Partial<Record<keyof RetentionDraft, RetentionFieldError>>;
      payload: null;
    };

export function validateRetentionDraft(
  draft: Partial<RetentionDraft> | Record<string, unknown> | null | undefined,
): RetentionValidationResult;
