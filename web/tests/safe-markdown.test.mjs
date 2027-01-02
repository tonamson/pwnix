import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {
  clampHeadingLevel,
  headingTagName,
  isSafeUrl,
  parseInline,
  parseMarkdown,
} from '../lib/safeMarkdown.mjs';

const ALLOWED_BLOCK_TYPES = new Set(['heading', 'paragraph', 'code', 'list', 'table']);
const ALLOWED_INLINE_TYPES = new Set(['text', 'strong', 'em', 'inlineCode', 'link']);

function walkInline(nodes, visitor) {
  for (const node of nodes) {
    visitor(node);
    if (Array.isArray(node.children)) walkInline(node.children, visitor);
  }
}

function collectInlineLinks(blocks) {
  const links = [];
  const visit = (nodes) => {
    walkInline(nodes, (node) => {
      if (node.type === 'link') links.push(node);
    });
  };
  for (const block of blocks) {
    if (block.type === 'heading' || block.type === 'paragraph') visit(block.children);
    if (block.type === 'list') for (const item of block.items) visit(item);
  }
  return links;
}

function assertOnlyAllowedNodes(blocks) {
  for (const block of blocks) {
    assert.ok(ALLOWED_BLOCK_TYPES.has(block.type), `unexpected block type: ${block.type}`);
    if (block.type === 'heading' || block.type === 'paragraph') {
      walkInline(block.children, (node) => {
        assert.ok(ALLOWED_INLINE_TYPES.has(node.type), `unexpected inline type: ${node.type}`);
      });
    }
    if (block.type === 'list') {
      for (const item of block.items) {
        walkInline(item, (node) => {
          assert.ok(ALLOWED_INLINE_TYPES.has(node.type), `unexpected inline type: ${node.type}`);
        });
      }
    }
    if (block.type === 'table') {
      for (const cell of [block.header, ...block.rows].flat()) {
        walkInline(cell, (node) => {
          assert.ok(ALLOWED_INLINE_TYPES.has(node.type), `unexpected inline type: ${node.type}`);
        });
      }
    }
  }
}

function plainText(blocks) {
  let out = '';
  const inline = (nodes) => {
    for (const node of nodes) {
      if (node.type === 'text' || node.type === 'inlineCode') out += node.value;
      if (Array.isArray(node.children)) inline(node.children);
    }
  };
  for (const block of blocks) {
    if (block.type === 'heading' || block.type === 'paragraph') inline(block.children);
    if (block.type === 'code') out += block.code;
    if (block.type === 'list') for (const item of block.items) inline(item);
    if (block.type === 'table') for (const cell of [block.header, ...block.rows].flat()) inline(cell);
  }
  return out;
}

test('headings levels 1-6 parse with inline content', () => {
  const blocks = parseMarkdown('# One\n## Two\n### Three\n#### Four\n##### Five\n###### Six');
  assert.deepEqual(
    blocks.map((b) => [b.type, b.level]),
    [
      ['heading', 1],
      ['heading', 2],
      ['heading', 3],
      ['heading', 4],
      ['heading', 5],
      ['heading', 6],
    ],
  );
  assert.deepEqual(blocks[0].children, [{type: 'text', value: 'One'}]);
});

test('paragraphs, bold, italic, inline code and lists render structurally', () => {
  const blocks = parseMarkdown(
    'Hello **bold** and *italic* with `code <b>x</b>`.\n\n- first\n- second\n\n3. third\n4. fourth',
  );
  assert.equal(blocks.length, 3);
  assert.equal(blocks[0].type, 'paragraph');
  const types = blocks[0].children.map((n) => n.type);
  assert.deepEqual(types, ['text', 'strong', 'text', 'em', 'text', 'inlineCode', 'text']);
  const codeNode = blocks[0].children.find((n) => n.type === 'inlineCode');
  assert.equal(codeNode.value, 'code <b>x</b>');

  assert.equal(blocks[1].type, 'list');
  assert.equal(blocks[1].ordered, false);
  assert.equal(blocks[1].items.length, 2);
  assert.deepEqual(blocks[1].items[0], [{type: 'text', value: 'first'}]);

  assert.equal(blocks[2].type, 'list');
  assert.equal(blocks[2].ordered, true);
  assert.equal(blocks[2].start, 3);
  assert.equal(blocks[2].items.length, 2);
  assert.deepEqual(blocks[2].items[1], [{type: 'text', value: 'fourth'}]);
});

test('fenced code blocks keep language label and literal content', () => {
  const markdown = 'Before\n\n```ts\nconst html = "<script>alert(1)</script>";\n```\n\nAfter';
  const blocks = parseMarkdown(markdown);
  assert.deepEqual(
    blocks.map((b) => b.type),
    ['paragraph', 'code', 'paragraph'],
  );
  assert.equal(blocks[1].language, 'ts');
  assert.equal(blocks[1].code, 'const html = "<script>alert(1)</script>";');

  const noLang = parseMarkdown('```\nplain\n```');
  assert.equal(noLang[0].language, null);
  assert.equal(noLang[0].code, 'plain');

  const unclosed = parseMarkdown('```\nstill code');
  assert.equal(unclosed.length, 1);
  assert.equal(unclosed[0].code, 'still code');
});

test('http(s) links become anchors-safe link nodes', () => {
  const blocks = parseMarkdown('See [docs](https://example.com/a?b=1) and [http](http://example.org).');
  const links = collectInlineLinks(blocks);
  assert.equal(links.length, 2);
  assert.equal(links[0].href, 'https://example.com/a?b=1');
  assert.deepEqual(links[0].children, [{type: 'text', value: 'docs'}]);
  assert.equal(links[1].href, 'http://example.org');
});

test('dangerous link schemes are never emitted as links', () => {
  const samples = [
    '[x](javascript:alert(1))',
    '[x](JaVaScRiPt:alert(1))',
    '[x](data:text/html,<script>alert(1)</script>)',
    '[x](vbscript:msgbox(1))',
    '[x](//evil.example/path)',
    '[x](/relative/path)',
    '[x](file:///etc/passwd)',
    '[x]( java\nscript:alert(1))',
  ];
  for (const sample of samples) {
    const blocks = parseMarkdown(sample);
    assert.equal(collectInlineLinks(blocks).length, 0, `unexpected link for ${sample}`);
    assertOnlyAllowedNodes(blocks);
    // The original syntax stays as inert text, not as a link node.
    assert.match(plainText(blocks), /x/);
  }
  assert.equal(isSafeUrl('javascript:alert(1)'), false);
  assert.equal(isSafeUrl('https://example.com'), true);
  assert.equal(isSafeUrl('http://example.com'), true);
});

test('raw HTML tags stay plain text and never become HTML nodes', () => {
  const payloads = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<iframe src="javascript:alert(1)"></iframe>',
    '<svg onload=alert(1)>',
  ];
  for (const payload of payloads) {
    const blocks = parseMarkdown(payload);
    assertOnlyAllowedNodes(blocks);
    const text = plainText(blocks);
    assert.ok(text.includes(payload), `payload should remain literal text: ${payload}`);
    const serialized = JSON.stringify(blocks);
    assert.equal(serialized.includes('"type":"html"'), false);
    assert.equal(serialized.includes('"dangerouslySetInnerHTML"'), false);
  }
});

test('HTML inside inline code and links labels stays text', () => {
  const blocks = parseMarkdown('`<img src=x onerror=alert(1)>` and [<b>label</b>](https://example.com)');
  assertOnlyAllowedNodes(blocks);
  const code = blocks[0].children.find((n) => n.type === 'inlineCode');
  assert.equal(code.value, '<img src=x onerror=alert(1)>');
  const link = collectInlineLinks(blocks)[0];
  assert.equal(link.href, 'https://example.com');
  assert.equal(link.children[0].value, '<b>label</b>');
});

test('inline parser handles unclosed markers without crashing', () => {
  assert.deepEqual(parseInline('**unclosed'), [{type: 'text', value: '**unclosed'}]);
  assert.deepEqual(parseInline('[label](https://example.com'), [
    {type: 'text', value: '[label](https://example.com'},
  ]);
  assert.deepEqual(parseMarkdown(''), []);
  assert.deepEqual(parseMarkdown(undefined), []);
});

test('SafeMarkdown component never uses dangerouslySetInnerHTML', () => {
  const source = readFileSync(new URL('../components/SafeMarkdown.tsx', import.meta.url), 'utf8');
  assert.equal(source.includes('dangerouslySetInnerHTML'), false);
  assert.equal(source.includes('innerHTML'), false);
  assert.ok(source.includes('rel="noopener noreferrer"'));
  assert.ok(source.includes('target="_blank"'));
  assert.ok(source.includes('isSafeUrl'));
});

test('heading mapping defaults to markdown levels and supports a base level', () => {
  assert.equal(clampHeadingLevel(1), 1);
  assert.equal(headingTagName(1), 'h1');
  assert.equal(headingTagName(3), 'h3');
  assert.equal(headingTagName(6), 'h6');

  assert.equal(clampHeadingLevel(1, 3), 3);
  assert.equal(clampHeadingLevel(2, 3), 4);
  assert.equal(clampHeadingLevel(3, 3), 5);
  assert.equal(clampHeadingLevel(4, 3), 6);
  assert.equal(clampHeadingLevel(5, 3), 6);
  assert.equal(clampHeadingLevel(6, 3), 6);
  assert.equal(headingTagName(1, 3), 'h3');
  assert.equal(headingTagName(4, 3), 'h6');
  assert.equal(clampHeadingLevel(1, 99), 6);
  assert.equal(clampHeadingLevel(1, 0), 1);
});

test('report previews pass headingBase=3 and SafeMarkdown defaults to base 1', () => {
  const safeMarkdown = readFileSync(
    new URL('../components/SafeMarkdown.tsx', import.meta.url),
    'utf8',
  );
  assert.ok(safeMarkdown.includes('headingBase = 1'));
  assert.ok(safeMarkdown.includes('headingBase?: number'));
  assert.ok(safeMarkdown.includes('clampHeadingLevel'));
  assert.ok(safeMarkdown.includes('headingTagName'));
  const reports = readFileSync(new URL('../components/ReportsClient.tsx', import.meta.url), 'utf8');
  assert.ok(reports.includes('<SafeMarkdown markdown={reportContent.markdown} headingBase={3} />'));
  const runView = readFileSync(new URL('../components/RunView.tsx', import.meta.url), 'utf8');
  assert.ok(runView.includes('<SafeMarkdown markdown={reportContent.markdown} headingBase={3} />'));
});

test('parseMarkdown: GFM table parses to a table block', () => {
  const [block] = parseMarkdown('| A | B |\n|---|---|\n| 1 | 2 |');
  assert.equal(block.type, 'table');
  assert.equal(block.header.length, 2);
  assert.equal(block.rows.length, 1);
  assert.equal(block.rows[0].length, 2);
  assertOnlyAllowedNodes([block]);
});

test('parseMarkdown: table alignment row', () => {
  const [block] = parseMarkdown('| A | B | C |\n|:--|:-:|--:|\n| 1 | 2 | 3 |');
  assert.deepEqual(block.align, ['left', 'center', 'right']);
});

test('parseMarkdown: escaped pipe stays literal in a cell', () => {
  const [block] = parseMarkdown('| A | B |\n|---|---|\n| a \\| b | c |');
  const text = block.rows[0][0].map((n) => n.value ?? '').join('');
  assert.ok(text.includes('|'));
  assert.equal(block.rows[0].length, 2);
});

test('parseMarkdown: pipes without a delimiter row are a paragraph', () => {
  const [block] = parseMarkdown('| A | B |\njust text');
  assert.equal(block.type, 'paragraph');
});

test('parseMarkdown: ragged body row pads to header width', () => {
  const [block] = parseMarkdown('| A | B |\n|---|---|\n| 1 |');
  assert.equal(block.type, 'table');
  assert.equal(block.rows[0].length, 2);
});
