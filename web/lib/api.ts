import {getToken, setToken} from '@/lib/token';
import type {Approval, CaseItem, ReportResponse, Run} from '@/lib/types';

export {getToken, setToken};

export const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? '';

// Centralized API route builders for the M3 endpoints so components never
// hand-assemble paths or forget to encode identifiers.
export const apiPaths = {
  engagements: () => '/api/v1/engagements',
  engagement: (id: string) => `/api/v1/engagements/${encodeURIComponent(id)}`,
  engagementThreads: (id: string) => `/api/v1/engagements/${encodeURIComponent(id)}/threads`,
  supervisorThreads: () => '/api/v1/supervisor/threads',
  supervisorThreadMessages: (id: string) =>
    `/api/v1/supervisor/threads/${encodeURIComponent(id)}/messages`,
  supervisorThreadEvents: (id: string) =>
    `/api/v1/supervisor/threads/${encodeURIComponent(id)}/events`,
  runsForEngagement: (engagementId: string) =>
    `/api/v1/runs?engagement_id=${encodeURIComponent(engagementId)}`,
  run: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}`,
  runAction: (id: string, action: 'pause' | 'resume' | 'stop') =>
    `/api/v1/runs/${encodeURIComponent(id)}/${action}`,
  runNodes: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}/nodes`,
  runEdges: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}/edges`,
  runCaseItems: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}/case-items`,
  runGraphSnapshots: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}/graph-snapshots`,
  runReport: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}/report`,
  runEvents: (id: string) => `/api/v1/runs/${encodeURIComponent(id)}/events`,
  approvals: (status: string) => `/api/v1/approvals?status=${encodeURIComponent(status)}`,
  approvalDecision: (id: string, action: 'approve' | 'deny') =>
    `/api/v1/approvals/${encodeURIComponent(id)}/${action}`,
} as const;

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

export async function apiFetch<T = unknown>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers = new Headers(init.headers);
  if (!headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const response = await fetch(`${API_BASE}${path}`, {...init, headers});
  if (!response.ok) {
    let code = '';
    let message =
      response.status === 401
        ? 'Unauthorized: invalid or missing token'
        : `Request failed with status ${response.status}`;
    try {
      const body = (await response.json()) as {error?: {code?: string; message?: string}};
      if (typeof body?.error?.message === 'string' && body.error.message.trim() !== '') {
        message = body.error.message;
      }
      if (typeof body?.error?.code === 'string') {
        code = body.error.code;
      }
    } catch {
      // Keep the fallback message when the error body is not JSON.
    }
    throw new ApiError(response.status, code, message);
  }
  if (response.status === 204) {
    return null as T;
  }
  return (await response.json()) as T;
}

export async function listApprovals(status = 'pending'): Promise<Approval[]> {
  const body = await apiFetch<{data: Approval[]}>(apiPaths.approvals(status));
  return body.data ?? [];
}

export async function listRunsByEngagement(engagementId: string): Promise<Run[]> {
  const body = await apiFetch<{data: Run[]}>(apiPaths.runsForEngagement(engagementId));
  return body.data ?? [];
}

// getRunReportOrNull treats the API's 404 (no report yet) as an expected state
// and returns null; other transport errors still propagate to the caller.
export async function getRunReportOrNull(runId: string): Promise<CaseItem | null> {
  try {
    const body = await apiFetch<ReportResponse>(apiPaths.runReport(runId));
    return body.report ?? null;
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return null;
    }
    throw err;
  }
}
