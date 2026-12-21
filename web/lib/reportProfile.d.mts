export type ReportProfileName =
  | 'bug_bounty'
  | 'client_redteam'
  | 'apt_attack'
  | 'technical_writeup';
export type ReportLanguageCode = 'en' | 'vi';
export const REPORT_PROFILES: ReportProfileName[];
export const REPORT_LANGUAGES: ReportLanguageCode[];
export const REPORT_PROFILE_LABEL_KEYS: Record<ReportProfileName, string>;
export function isValidReportProfile(profile: unknown): profile is ReportProfileName;
export function isValidReportLanguage(language: unknown): language is ReportLanguageCode;
export function buildReportProfilePayload(input?: Record<string, unknown>): Record<string, unknown>;
export function buildReportExportApprovalPayload(input?: Record<string, unknown>): Record<string, unknown>;
export function buildPOCReplayApprovalPayload(input?: Record<string, unknown>): Record<string, unknown>;
export function buildPOCReplayRequestPayload(input?: Record<string, unknown>): Record<string, unknown>;
export function buildPOCPackagePayload(input?: Record<string, unknown>): Record<string, unknown>;
export function parseReplayArgsInput(raw: unknown): string[] | null;
export function buildSupervisorReportLink(engagementId: string, reportRunId: string): string;
export function buildReportProfileQuery(input?: Record<string, unknown>): string;
export function reportPreviewSummary(preview: unknown): {
  verified_findings: number;
  unverified_findings: number;
  headings: string[];
  blocks: unknown[];
  markdown: string;
  summary: string;
  narrative_status: string;
  input_hash: string;
};
export function reportLanguageIndependent(uiLocale: string, reportLanguage: string): ReportLanguageCode;
