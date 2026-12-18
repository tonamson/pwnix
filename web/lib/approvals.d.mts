export type ApprovalHashRow = {
  kind: 'approval' | 'invocation';
  value: string;
};

export function approvalHashRows(approval: {
  approval_hash?: string;
  invocation_hash?: string;
}): ApprovalHashRow[];
