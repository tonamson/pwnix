import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('global LLM system prompt API and Settings General UI are wired', () => {
  const paths = read('../lib/apiPaths.mjs');
  assert.ok(paths.includes("llmPromptSettings: () => '/api/v1/settings/llm-prompt'"));
  assert.ok(read('../lib/apiPaths.d.mts').includes('llmPromptSettings: () => string;'));

  const api = read('../lib/api.ts');
  for (const fn of ['getLLMPromptSettings', 'updateLLMPromptSettings', 'resetLLMPromptSettings']) {
    assert.ok(api.includes(`export function ${fn}`), `${fn} exists`);
  }
  assert.ok(read('../lib/types.ts').includes('export type LLMPromptSettings'));

  const card = read('../components/GlobalSystemPromptCard.tsx');
  assert.ok(card.includes('data-testid="settings-global-system-prompt"'));
  assert.ok(card.includes('getLLMPromptSettings'));
  assert.ok(card.includes('updateLLMPromptSettings'));
  assert.ok(card.includes('resetLLMPromptSettings'));
  assert.ok(card.includes('htmlFor="global-system-prompt-textarea"'));
  assert.ok(card.includes('id="global-system-prompt-textarea"'));
  assert.ok(!card.includes('dangerouslySetInnerHTML'));

  const general = read('../components/GeneralClient.tsx');
  assert.ok(general.includes("from '@/components/GlobalSystemPromptCard'"));
  assert.ok(general.includes('<GlobalSystemPromptCard />'));
  assert.ok(general.includes("t('healthTitle')"), 'existing General settings remain');
});

test('global prompt copy exists in EN and VI with matching placeholders', () => {
  const placeholders = (value) => [...String(value).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  const keys = Object.keys(en.SettingsGeneral).filter((key) => key.startsWith('globalPrompt'));
  assert.ok(keys.length >= 15);
  for (const key of [...keys, 'subtitle']) {
    assert.equal(typeof en.SettingsGeneral[key], 'string', `en.SettingsGeneral.${key}`);
    assert.equal(typeof vi.SettingsGeneral[key], 'string', `vi.SettingsGeneral.${key}`);
    assert.deepEqual(placeholders(vi.SettingsGeneral[key]), placeholders(en.SettingsGeneral[key]));
    assert.notEqual(vi.SettingsGeneral[key], en.SettingsGeneral[key], `${key} is translated`);
  }
  assert.match(en.SettingsGeneral.globalPromptDefaultHint, /database/i);
  assert.match(vi.SettingsGeneral.globalPromptDefaultHint, /cơ sở dữ liệu/i);
  assert.ok(!JSON.stringify(en.SettingsGeneral).includes('llm-system-prompt-suffix.md'));
  assert.ok(!JSON.stringify(vi.SettingsGeneral).includes('llm-system-prompt-suffix.md'));
});
