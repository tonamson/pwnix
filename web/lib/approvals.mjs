// Renders at most one approval-hash row per distinct value. Task 14 approvals
// return approval_hash and invocation_hash with the same value; legacy cards
// should not show the same hash twice.

export function approvalHashRows(approval) {
  if (!approval || typeof approval !== 'object') return [];
  const approvalHash =
    typeof approval.approval_hash === 'string' ? approval.approval_hash.trim() : '';
  const invocationHash =
    typeof approval.invocation_hash === 'string' ? approval.invocation_hash.trim() : '';
  if (approvalHash) {
    const rows = [{kind: 'approval', value: approvalHash}];
    if (invocationHash && invocationHash !== approvalHash) {
      rows.push({kind: 'invocation', value: invocationHash});
    }
    return rows;
  }
  if (invocationHash) return [{kind: 'invocation', value: invocationHash}];
  return [];
}
