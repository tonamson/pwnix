export function paginateRows<T>(
  rows: readonly T[] | null | undefined,
  pageSize: number,
): {visible: T[]; hasNext: boolean};
