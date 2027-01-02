export type MarkdownInline =
  | {type: 'text'; value: string}
  | {type: 'strong'; children: MarkdownInline[]}
  | {type: 'em'; children: MarkdownInline[]}
  | {type: 'inlineCode'; value: string}
  | {type: 'link'; href: string; children: MarkdownInline[]};

export type MarkdownBlock =
  | {type: 'heading'; level: 1 | 2 | 3 | 4 | 5 | 6; children: MarkdownInline[]}
  | {type: 'paragraph'; children: MarkdownInline[]}
  | {type: 'code'; language: string | null; code: string}
  | {type: 'list'; ordered: boolean; start: number; items: MarkdownInline[][]}
  | {
      type: 'table';
      header: MarkdownInline[][];
      align: ('left' | 'center' | 'right' | null)[];
      rows: MarkdownInline[][][];
    };

export function parseMarkdown(source: string): MarkdownBlock[];
export function parseInline(source: string, allowLinks?: boolean): MarkdownInline[];
export function isSafeUrl(raw: unknown): raw is string;
export function clampHeadingLevel(level: number, base?: number): number;
export function headingTagName(level: number, base?: number): `h${1 | 2 | 3 | 4 | 5 | 6}`;
