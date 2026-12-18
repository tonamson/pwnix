import type {LogAuditExportQuery} from './apiPaths.mjs';

export const AUDIT_EXPORT_LIMIT: number;
export function auditExportQuery(query?: LogAuditExportQuery): LogAuditExportQuery;
export function defaultSystemLogFilename(file?: string): string;
