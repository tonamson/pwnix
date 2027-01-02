// Client-side pagination window over an in-memory list. The backend approvals
// list is unpaged, so the UI slices it. Given a total count, a requested page
// (1-based) and a page size, it returns the clamped page plus the slice bounds,
// so a page that points past the end (the list shrank after items were decided)
// falls back to the last page instead of showing an empty window.
//
// @param {number} total
// @param {number} page
// @param {number} pageSize
// @returns {{page: number, pages: number, start: number, end: number}}
export function pageWindow(total, page, pageSize) {
  const size = Math.max(1, Math.floor(pageSize) || 1);
  const count = Math.max(0, Math.floor(total) || 0);
  const pages = Math.max(1, Math.ceil(count / size));
  const clamped = Math.min(Math.max(1, Math.floor(page) || 1), pages);
  const start = (clamped - 1) * size;
  const end = Math.min(count, start + size);
  return {page: clamped, pages, start, end};
}
