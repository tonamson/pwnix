import type {ReportFinding, ReportModel} from './types';

export type ReportLang = 'en' | 'vi';
export type CaseItemStatusInput = 'open' | 'verified' | 'rejected' | 'closed';

export const REPORT_LANGS: readonly string[];
export const CASE_ITEM_STATUS_VALUES: readonly string[];

export function normalizeReportLang(value: unknown): ReportLang;
export function parseReportContent(value: unknown): Record<string, unknown> | null;
export function selectReportMarkdown(value: unknown, lang: string): string;
export function reportSummaryFields(value: unknown): {
  summary: string;
  markdownEn: string;
  markdownVi: string;
  markdown: string;
  verified: number;
  unverified: number;
  rejected: number;
  persistence: 'present' | 'not_performed' | '';
  graphMmd: string;
  model: ReportModel | null;
  warnings: string[];
};
export function reportFindingSections(model: ReportModel | Record<string, unknown> | null): {
  verified: ReportFinding[];
  unverified: ReportFinding[];
  rejected: ReportFinding[];
};
export function caseItemStatusPayload(status: CaseItemStatusInput): {status: CaseItemStatusInput};
