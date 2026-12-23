export type ApiErrorDetails = {
  approvalId?: string;
  approvalHash?: string;
  approvalKind?: string;
  requiredClasses?: string[];
  requiredApprovals?: Array<{
    actionClass: string;
    approvalId: string;
    approvalHash: string;
  }>;
  reason?: string;
  metric?: string;
  limit?: number;
  value?: number;
  engagementId?: string;
};

export const UNAUTHORIZED_MESSAGE: string;

export class ApiError extends Error {
  status: number;
  code: string;
  details: ApiErrorDetails;

  constructor(status: number, code: string, message: string, details?: ApiErrorDetails);
}

export function parseErrorEnvelope(status: number, text: string): ApiError;
