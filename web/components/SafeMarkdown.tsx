import {Fragment, type ReactNode} from 'react';
import {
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
            className="rounded bg-surface-2 px-1 py-0.5 font-mono text-[0.85em] text-text"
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

function renderBlock(block: MarkdownBlock, index: number): ReactNode {
  switch (block.type) {
    case 'heading': {
      const level = Math.min(6, Math.max(1, block.level));
      const Tag = `h${level}` as 'h1' | 'h2' | 'h3' | 'h4' | 'h5' | 'h6';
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
          className="my-3 overflow-hidden rounded-card border border-border bg-surface-2"
        >
          {block.language ? (
            <div className="border-b border-border px-3 py-1 font-mono text-[11px] uppercase tracking-wide text-muted">
              {block.language}
            </div>
          ) : null}
          <pre className="overflow-x-auto p-3 text-xs leading-5">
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
    default:
      return null;
  }
}

export default function SafeMarkdown({
  markdown,
  className,
}: {
  markdown: string;
  className?: string;
}) {
  const blocks = parseMarkdown(typeof markdown === 'string' ? markdown : '');
  return (
    <div className={cn('break-words text-text', className)}>{blocks.map(renderBlock)}</div>
  );
}
