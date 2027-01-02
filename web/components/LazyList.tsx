'use client';

import {useState, type ReactNode} from 'react';

// Scroll box that renders a page at a time and grows when the reader nears the
// bottom. ponytail: data is already in memory, so this only limits the DOM;
// server-side paging is the next step if payloads get heavy.
export default function LazyList<T>({
  items,
  children,
  moreLabel,
  pageSize = 10,
}: {
  items: T[];
  children: (item: T) => ReactNode;
  moreLabel: string;
  pageSize?: number;
}) {
  const [count, setCount] = useState(pageSize);
  const more = () => setCount((current) => Math.min(current + pageSize, items.length));

  return (
    <div
      className="max-h-[28rem] space-y-2 overflow-y-auto"
      onScroll={(event) => {
        const box = event.currentTarget;
        if (count < items.length && box.scrollHeight - box.scrollTop - box.clientHeight < 80) more();
      }}
    >
      {items.slice(0, count).map(children)}
      {count < items.length ? (
        <button type="button" onClick={more} className="w-full py-2 text-xs text-primary hover:underline">
          {moreLabel} ({count}/{items.length})
        </button>
      ) : null}
    </div>
  );
}
