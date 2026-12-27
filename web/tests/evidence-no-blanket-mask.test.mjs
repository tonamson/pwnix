import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, existsSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const webRoot = fileURLToPath(new URL('..', import.meta.url));

function sourceFiles(dir, exts) {
  const out = [];
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir).sort()) {
    const full = join(dir, name);
    if (full.includes('node_modules') || full.includes('/.next') || full.includes('/out')) continue;
    try {
      const stat = readFileSync(full);
      void stat;
    } catch {
      continue;
    }
    if (name.endsWith('.tsx') || name.endsWith('.ts') || name.endsWith('.mjs')) out.push(full);
  }
  return out;
}

test('no blanket masking helpers exist outside evidence.mjs', () => {
  const files = [...sourceFiles(join(webRoot, 'components'), ['.tsx']), ...sourceFiles(join(webRoot, 'lib'), ['.mjs'])];
  const banned = /\b(?:alwaysMask|redactAll|maskAllSecrets|maskedSecret|maskValue|blanketMask)\b/;
  const offenders = [];
  for (const file of files) {
    if (file.endsWith('/lib/evidence.mjs')) continue;
    const src = readFileSync(file, 'utf8');
    if (banned.test(src)) offenders.push(file.slice(webRoot.length));
  }
  assert.deepEqual(offenders, [], `blanket masking helpers found: ${offenders.join(', ')}`);
});

test('maskEvidence is implemented only in evidence.mjs and Vault no longer defines a blanket helper', () => {
  const evidence = readFileSync(join(webRoot, 'lib', 'evidence.mjs'), 'utf8');
  assert.ok(evidence.includes('export function maskEvidence'));
  const vault = readFileSync(join(webRoot, 'components', 'VaultClient.tsx'), 'utf8');
  assert.ok(!vault.includes('function maskedSecret'));
  assert.ok(vault.includes('EvidenceValue'));
  assert.ok(vault.includes("t('evidenceNotLinked')"));
  // Vault credentials still display only the server-masked form.
  assert.ok(vault.includes('secret_masked'));
  assert.ok(vault.includes("'****'"));
});

test('EvidenceValue never uses storage, URL, raw HTML or console for values', () => {
  const src = readFileSync(join(webRoot, 'components', 'EvidenceValue.tsx'), 'utf8');
  for (const forbidden of ['localStorage', 'sessionStorage', 'console.', 'dangerouslySetInnerHTML', 'window.location', 'history.push', 'URLSearchParams']) {
    assert.ok(!src.includes(forbidden), `EvidenceValue must not use ${forbidden}`);
  }
  assert.ok(src.includes("getArtifactContent(artifactId, {purpose})"));
  assert.ok(src.includes('postArtifactAccess(artifactId, accessEventPayload'));
  assert.ok(src.includes("purpose: 'download'"));
  assert.ok(src.includes('maskEvidence'));
  assert.ok(src.includes('displayPolicy'));
  assert.ok(src.includes('navigator.clipboard.writeText'));
  // Clipboard write occurs after the server audit call.
  const auditPos = src.indexOf('await postArtifactAccess(');
  const clipPos = src.indexOf('await navigator.clipboard.writeText');
  assert.ok(auditPos >= 0 && clipPos > auditPos, 'audit precedes clipboard write');
});
