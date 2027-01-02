import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';

const modal = readFileSync(
  fileURLToPath(new URL('../components/EngagementFormModal.tsx', import.meta.url)),
  'utf8',
);
const client = readFileSync(
  fileURLToPath(new URL('../components/EngagementsClient.tsx', import.meta.url)),
  'utf8',
);

test('create form leads with test target + blackbox/whitebox, not admin fields', () => {
  // The target is the required field; name is optional (auto-derived).
  assert.match(modal, /targetRequired/);
  assert.doesNotMatch(modal, /nameRequired/);
  assert.match(modal, /deriveName/);
  // Both test styles are selectable.
  assert.match(modal, /'blackbox'/);
  assert.match(modal, /'whitebox'/);
  assert.match(modal, /t\('blackbox'\)/);
  assert.match(modal, /t\('whitebox'\)/);
  // Admin/authorization fields are tucked into a collapsed Advanced section.
  assert.match(modal, /<details/);
  assert.match(modal, /advancedLegend/);
  for (const adminKey of ['client', 'contractRef', 'authorizedBy', 'validFrom', 'validTo']) {
    assert.match(modal, new RegExp(`t\\('${adminKey}'\\)`));
  }
});

test('submit carries test_type + source_ref, and a blackbox scope target', () => {
  assert.match(modal, /test_type: form\.testType/);
  assert.match(modal, /source_ref: isWhitebox \? target : ''/);
  // Blackbox target is passed as the scope seed; whitebox is not.
  assert.match(modal, /mode === 'create' && !isWhitebox \? target : undefined/);
});

test('environment must be explicitly declared, not pre-defaulted to a side', () => {
  // No pre-picked side: the selector starts unselected so the operator must
  // choose lab or production (defaulting to either one is unsafe — lab skips
  // Tor, production forces it).
  assert.match(modal, /environment: '',/);
  // Submit is blocked until an environment is chosen.
  assert.match(modal, /environmentRequired/);
  assert.match(modal, /nextErrors\.environment/);
  // The chosen value is still what gets submitted.
  assert.match(modal, /environment: form\.environment/);
});

test('blackbox target is seeded as a scope rule on create', () => {
  assert.match(client, /function scopeTypeFor/);
  assert.match(client, /createScopeRule\(created\.id, \{type: scopeTypeFor\(target\), value: target\}\)/);
  // Scope seeding is best-effort — failure must not lose the engagement.
  assert.match(client, /scopeSeedFailed/);
});
