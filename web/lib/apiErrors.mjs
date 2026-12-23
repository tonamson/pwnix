// Shared API error type and response envelope parser. Kept in a plain ESM
// module so Node tests can exercise parsing behavior directly; the browser
// client imports and re-exports these bindings.

export class ApiError extends Error {
  constructor(status, code, message, details = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const UNAUTHORIZED_MESSAGE = 'Request rejected — reload the page to reconnect.';

function errorFallbackMessage(status) {
  return status === 401 ? UNAUTHORIZED_MESSAGE : `Request failed with status ${status}`;
}

function stringField(record, key) {
  const value = record[key];
  return typeof value === 'string' ? value : '';
}

function numberField(record, key) {
  const value = record[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

export function parseErrorEnvelope(status, text) {
  let code = '';
  let message = errorFallbackMessage(status);
  let details = {};
  if (text.trim() !== '') {
    try {
      const body = JSON.parse(text);
      if (body !== null && typeof body === 'object') {
        const record = body;
        const error = record.error;
        if (error !== null && typeof error === 'object') {
          const nested = error;
          if (typeof nested.message === 'string' && nested.message.trim() !== '') {
            message = nested.message;
          }
          if (typeof nested.code === 'string') {
            code = nested.code;
          }
        } else if (typeof error === 'string') {
          // V2 flat envelopes: 409 cap_reached / step_up_required include
          // structured detail fields alongside the error code.
          code = error;
          const reason = stringField(record, 'reason');
          const approvalId = stringField(record, 'approval_id');
          const approvalHash = stringField(record, 'approval_hash');
          const approvalKind = stringField(record, 'approval_kind');
          const requiredClasses = Array.isArray(record.required_classes)
            ? record.required_classes.filter(
                (item) => typeof item === 'string' && item.trim() !== '',
              )
            : [];
          const requiredApprovals = Array.isArray(record.required_approvals)
            ? record.required_approvals
                .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
                .map((item) => ({
                  actionClass:
                    typeof item.action_class === 'string' ? item.action_class : '',
                  approvalId:
                    typeof item.approval_id === 'string' ? item.approval_id : '',
                  approvalHash:
                    typeof item.approval_hash === 'string' ? item.approval_hash : '',
                }))
                .filter((item) => item.approvalId && item.approvalHash)
            : [];
          const metric = stringField(record, 'metric');
          const limit = numberField(record, 'limit');
          const value = numberField(record, 'value');
          const engagementId = stringField(record, 'engagement_id');
          details = {
            approvalId: approvalId || undefined,
            approvalHash: approvalHash || undefined,
            approvalKind: approvalKind || undefined,
            requiredClasses: requiredClasses.length > 0 ? requiredClasses : undefined,
            requiredApprovals: requiredApprovals.length > 0 ? requiredApprovals : undefined,
            reason: reason || undefined,
            metric: metric || undefined,
            limit,
            value,
            engagementId: engagementId || undefined,
          };
          const explicitMessage = stringField(record, 'message');
          if (explicitMessage) {
            message = explicitMessage;
          } else if (code === 'cap_reached' && metric) {
            message =
              typeof limit === 'number'
                ? `cap reached for ${metric} (limit ${limit})`
                : `cap reached for ${metric}`;
          } else if (reason) {
            message = reason;
          } else {
            message = code.replace(/_/g, ' ');
          }
        }
      }
    } catch {
      // Keep the status-based fallback when the error body is not JSON.
    }
  }
  if (status === 401) message = UNAUTHORIZED_MESSAGE;
  return new ApiError(status, code, message, details);
}
