import {Fragment, type ReactNode} from 'react';
import {
  clampHeadingLevel,
  headingTagName,
  isSafeUrl,
  parseMarkdown,
  type MarkdownBlock,
  type MarkdownInline,
} from '@/lib/safeMarkdown.mjs';
import {cn} from '@/lib/cn';

const HEADING_CLASS: Record<number, string> = {
  1: 'text-xl',
  2: 'text-lg',
  3: 'text-base',
  4: 'text-sm uppercase tracking-wide',
  5: 'text-sm',
  6: 'text-xs uppercase tracking-wide',
};

function renderInline(nodes: MarkdownInline[]): ReactNode {
  return nodes.map((node, index) => {
    switch (node.type) {
      case 'text':
        return <Fragment key={index}>{node.value}</Fragment>;
      case 'strong':
        return (
          <strong key={index} className="font-semibold">
            {renderInline(node.children)}
          </strong>
        );
      case 'em':
        return (
          <em key={index} className="italic">
            {renderInline(node.children)}
          </em>
        );
      case 'inlineCode':
        return (
          <code
            key={index}
            className="rounded-none bg-surface-2 px-1 py-0.5 font-mono text-[0.85em] text-text"
          >
            {node.value}
          </code>
        );
      case 'link': {
        if (!isSafeUrl(node.href)) {
          return <Fragment key={index}>{renderInline(node.children)}</Fragment>;
        }
        return (
          <a
            key={index}
            href={node.href}
            target="_blank"
            rel="noopener noreferrer"
            className="text-primary underline underline-offset-2 hover:opacity-80"
          >
            {renderInline(node.children)}
          </a>
        );
      }
      default:
        return null;
    }
  });
}

function renderBlock(block: MarkdownBlock, index: number, headingLevel?: number): ReactNode {
  switch (block.type) {
    case 'heading': {
      const level = headingLevel ?? clampHeadingLevel(block.level);
      const Tag = headingTagName(level) as 'h1' | 'h2' | 'h3' | 'h4' | 'h5' | 'h6';
      return (
        <Tag
          key={index}
          className={cn('mt-4 mb-2 font-semibold text-text first:mt-0', HEADING_CLASS[level])}
        >
          {renderInline(block.children)}
        </Tag>
      );
    }
    case 'paragraph':
      return (
        <p key={index} className="my-2 text-sm leading-6 text-text">
          {renderInline(block.children)}
        </p>
      );
    case 'code':
      return (
        <div
          key={index}
          className="my-3 overflow-hidden rounded-none border border-border bg-surface-2"
        >
          {block.language ? (
            <div className="border-b border-border px-3 py-1 font-mono text-[11px] uppercase tracking-wide text-muted">
              {block.language}
            </div>
          ) : null}
          <pre className="max-h-80 overflow-auto p-3 text-xs leading-5">
            <code className="font-mono text-text">{block.code}</code>
          </pre>
        </div>
      );
    case 'list': {
      const ListTag = block.ordered ? 'ol' : 'ul';
      return (
        <ListTag
          key={index}
          start={block.ordered ? block.start : undefined}
          className={cn(
            'my-2 space-y-1 pl-5 text-sm leading-6 text-text',
            block.ordered ? 'list-decimal' : 'list-disc',
          )}
        >
          {block.items.map((item, itemIndex) => (
            <li key={itemIndex}>{renderInline(item)}</li>
          ))}
        </ListTag>
      );
    }
    case 'table': {
      const alignClass = (a: 'left' | 'center' | 'right' | null) =>
        a === 'center' ? 'text-center' : a === 'right' ? 'text-right' : 'text-left';
      return (
        <div
          key={index}
          className="my-3 overflow-x-auto rounded-none border border-border"
        >
          <table className="w-full border-collapse text-sm">
            <thead className="bg-surface-2">
              <tr>
                {block.header.map((cell, cellIndex) => (
                  <th
                    key={cellIndex}
                    className={cn(
                      'border border-border px-3 py-1.5 font-semibold text-text',
                      alignClass(block.align[cellIndex] ?? null),
                    )}
                  >
                    {renderInline(cell)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, rowIndex) => (
                <tr key={rowIndex}>
                  {row.map((cell, cellIndex) => (
                    <td
                      key={cellIndex}
                      className={cn(
                        'border border-border px-3 py-1.5 text-text',
                        alignClass(block.align[cellIndex] ?? null),
                      )}
                    >
                      {renderInline(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    }
    default:
      return null;
  }
}

export default function SafeMarkdown({
  markdown,
  className,
  headingBase = 1,
}: {
  markdown: string;
  className?: string;
  headingBase?: number;
}) {
  const blocks = parseMarkdown(typeof markdown === 'string' ? markdown : '');
  const base = clampHeadingLevel(1, headingBase);
  let previousLevel = base > 1 ? base - 1 : 0;
  return (
    <div className={cn('break-words text-text', className)}>
      {blocks.map((block, index) => {
        if (block.type !== 'heading') return renderBlock(block, index);
        let level = clampHeadingLevel(block.level, base);
        if (base > 1) {
          // Keep rendered headings monotonic and avoid skips inside a card
          // whose surrounding hierarchy already starts at `base`.
          level = Math.min(level, Math.min(6, previousLevel + 1));
        }
        previousLevel = level;
        return renderBlock(block, index, level);
      })}
    </div>
  );
}
