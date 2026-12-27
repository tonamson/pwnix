import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const css = readFileSync(new URL('../app/globals.css', import.meta.url), 'utf8');

function themeTokens(theme) {
  const start = css.indexOf(`[data-theme="${theme}"] {`);
  assert.ok(start >= 0, `theme block ${theme}`);
  const block = css.slice(start, css.indexOf('}', start));
  return Object.fromEntries(
    [...block.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)].map(([, name, hex]) => [name, hex]),
  );
}
function rgb(hex) {
  const value = hex.replace('#', '');
  return [0, 2, 4].map((offset) => parseInt(value.slice(offset, offset + 2), 16));
}
function luminance(hex) {
  const [r, g, b] = rgb(hex).map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function ratio(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}
function blend(fg, bg, alpha) {
  const f = rgb(fg);
  const b = rgb(bg);
  return '#' + f.map((c, i) => Math.round(c * alpha + b[i] * (1 - alpha)).toString(16).padStart(2, '0')).join('');
}

test('Tactical Telemetry and Swiss Industrial Print token palettes are canonical', () => {
  const dark = themeTokens('dark');
  const light = themeTokens('light');
  assert.equal(dark.bg, '#0A0A0A');
  assert.equal(dark.surface, '#121212');
  assert.equal(dark['surface-2'], '#1A1A1A');
  assert.equal(dark.border, '#2A2A2A');
  assert.equal(dark.text, '#EAEAEA');
  assert.equal(dark.muted, '#9A9A9A');
  assert.equal(light.bg, '#F4F4F0');
  assert.equal(light.surface, '#FFFFFF');
  assert.equal(light.text, '#111111');
  assert.ok(css.includes('--radius: 0px;'));
  assert.ok(css.includes('prefers-reduced-motion: reduce'));
  assert.ok(css.includes('prefers-contrast: more'));
  assert.ok(css.includes('body::after'), 'static CRT scanline overlay exists');
  assert.ok(css.includes('[data-theme="light"] body::after'), 'CRT overlay disabled for light print');
});

for (const theme of ['dark', 'light']) {
  test(`${theme} token pairs meet WCAG AA text contrast and 3:1 focus contrast`, () => {
    const t = themeTokens(theme);
    const surfaces = [t.bg, t.surface, t['surface-2'], blend(t['surface-2'], t.surface, 0.4)];
    for (const surface of surfaces) {
      for (const [name, color] of [
        ['text', t.text],
        ['muted', t.muted],
        ['primary', t.primary],
        ['danger', t.danger],
        ['success', t.success],
        ['warning', t.warning],
      ]) {
        assert.ok(ratio(color, surface) >= 4.5, `${theme} ${name} ${color} on ${surface}: ${ratio(color, surface).toFixed(2)}`);
      }
      assert.ok(ratio(t.ring, surface) >= 3, `${theme} ring on ${surface}`);
    }
    assert.ok(ratio(t['primary-foreground'], t.primary) >= 4.5, `${theme} primary button`);
    assert.ok(ratio(t['danger-foreground'], t.danger) >= 4.5, `${theme} danger button`);
    for (const surface of surfaces) {
      assert.ok(ratio(t.text, surface) >= 4.5);
    }
    for (const [color, alpha] of [
      [t.primary, 0.05],
      [t.danger, 0.1],
      [t.success, 0.15],
      [t.warning, 0.15],
    ]) {
      assert.ok(ratio(color, blend(color, t['surface-2'], alpha)) >= 4.5, `${theme} badge tint ${color}`);
    }
  });
}

test('global harness CSS has no gradients, soft shadows, old rounded tokens or CVE-only overrides', () => {
  const code = css.replace(/\/\*[\s\S]*?\*\//g, '');
  assert.doesNotMatch(code, /linear-gradient|radial-gradient|conic-gradient/);
  const shadows = [...code.matchAll(/box-shadow\s*:\s*([^;]+);/gi)].map((m) => m[1].trim());
  assert.ok(shadows.every((value) => value === 'none'), `global shadows: ${shadows.join(', ')}`);
  assert.doesNotMatch(code, /border-radius:\s*(?:0\.[1-9]|[1-9])/);
  assert.ok(!css.includes('#e61919'), 'legacy low-contrast red removed');
  assert.ok(css.includes('--font-display: "IBM Plex Mono"'));
});
