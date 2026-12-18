// Pure pagination helper for the Stats UI. The usage breakdown API has no
// total count, so callers request one extra row (pageSize + 1) and use the
// overflow row to derive whether a next page exists without showing it.

export function paginateRows(rows, pageSize) {
  const list = Array.isArray(rows) ? rows : [];
  const size = Number.isFinite(pageSize) && pageSize > 0 ? Math.trunc(pageSize) : 0;
  return {
    visible: size > 0 ? list.slice(0, size) : [],
    hasNext: size > 0 && list.length > size,
  };
}
