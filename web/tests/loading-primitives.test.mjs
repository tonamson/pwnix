import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const skeleton = readFileSync(new URL('../components/ui/Skeleton.tsx', import.meta.url), 'utf8');
const spinner = readFileSync(new URL('../components/ui/Spinner.tsx', import.meta.url), 'utf8');
const barrel = readFileSync(new URL('../components/ui/index.ts', import.meta.url), 'utf8');
const css = readFileSync(new URL('../app/globals.css', import.meta.url), 'utf8');

test('Skeleton renders the harness loading class and is aria-hidden', () => {
  assert.ok(skeleton.includes('pwnix-skeleton'), 'uses the shared harness loading class');
  assert.ok(skeleton.includes('aria-hidden="true"'), 'decorative block is hidden from a11y tree');
  for (const v of ['block', 'line', 'avatar', 'card']) {
    assert.ok(skeleton.includes(`${v}:`), `exposes the ${v} variant`);
  }
});

test('loading pulse and dots are token-driven and reduced-motion safe', () => {
  assert.ok(css.includes('.pwnix-skeleton'), 'skeleton class defined');
  assert.ok(css.includes('@keyframes pwnix-pulse'), 'loading pulse keyframes defined');
  assert.ok(css.includes('var(--surface-2)'), 'skeleton base uses a brand surface token');
  assert.ok(css.includes('var(--primary)'), 'loading pulse/dots tint with the hazard accent token');
  assert.ok(!/#[0-9a-fA-F]{3,6}/.test(css.split('.pwnix-skeleton')[1].split('rt-screen')[0]),
    'no hardcoded hex between the skeleton and status-screen blocks');
  // Motion only runs when the user has not asked to reduce it.
  const noPref = css.match(/@media \(prefers-reduced-motion: no-preference\)/g) || [];
  assert.ok(noPref.length >= 2, 'loading pulse and dot animation each gated behind no-preference');
});

test('Spinner and LoadingDots are brand-coloured status regions and exported', () => {
  assert.ok(spinner.includes('text-primary'), 'spinner uses the flame brand token');
  assert.ok(spinner.includes('motion-safe:animate-spin'), 'spin honours reduced motion');
  assert.ok(spinner.includes('role="status"'), 'spinner is an a11y status region');
  assert.ok(spinner.includes('pwnix-dot'), 'LoadingDots renders brand dots');
  assert.ok(spinner.includes('sr-only'), 'label falls back to screen-reader-only text');
  assert.ok(barrel.includes("from './Spinner'"), 'barrel re-exports the spinner primitives');
  assert.ok(barrel.includes('LoadingDots'), 'LoadingDots exported from the ui barrel');
});
