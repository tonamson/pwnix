// Pure deriver for the live progress panel. Maps run workers to ONE coarse
// line each — role, current tool, status, node objective — and deliberately
// drops every LLM-content field (text/arguments/messages/input/output). The
// live panel shows progress + liveness, never transcript. Kept React-free for
// node --test.

export function workerLines(workers) {
  if (!Array.isArray(workers)) return [];
  return workers.map((w) => {
    const role = w.agent_role || w.node_type || 'worker';
    const tool = w.last_activity && w.last_activity.tool_name;
    return {
      role,
      label: tool ? String(tool) : 'đang chuẩn bị',
      status: w.status || 'unknown',
      context: w.title || '',
    };
  });
}
