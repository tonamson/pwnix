import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {serverDisplayValue, serverInputValue} from '../lib/settingsDisplay.mjs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const en = JSON.parse(read('../messages/en.json'));
const vi = JSON.parse(read('../messages/vi.json'));

test('serverDisplayValue renders exact server values, Not set and zero meaning with no fallback', () => {
  assert.equal(serverDisplayValue(undefined, 'requests/min', {unsetKey: 'Not set'}), 'Not set');
  assert.equal(serverDisplayValue(null, 'requests/min', {unsetKey: 'Not set'}), 'Not set');
  assert.equal(serverDisplayValue('', 'requests/min', {unsetKey: 'Not set'}), 'Not set');
  assert.equal(serverDisplayValue(0, 'queries/min', {unsetKey: 'Not set', zeroMeaningKey: 'unlimited'}), '0 queries/min (unlimited)');
  assert.equal(serverDisplayValue(0, '', {unsetKey: 'Not set'}), '0');
  assert.equal(serverDisplayValue(5, 'requests/min', {unsetKey: 'Not set'}), '5 requests/min');
  assert.equal(serverInputValue(0), '0');
  assert.equal(serverInputValue(undefined), '');
  assert.equal(serverInputValue(null), '');
  assert.equal(serverInputValue(12), '12');
});

test('RateLimits uses server truth, effective L3 preview, units and zero meaning instead of client defaults', () => {
  const src = read('../components/RateLimitsClient.tsx');
  assert.ok(src.includes("from '@/lib/settingsDisplay.mjs'"));
  assert.ok(src.includes('serverInputValue(') && src.includes('serverDisplayValue('));
  assert.ok(!/\?\?\s*(?:100|200|60|10|2)\b/.test(src), 'no client fallback numbers');
  assert.ok(!/default_requests_per_minute:\s*'5'/.test(src), 'no fabricated default form value');
  assert.ok(src.includes('getEffectiveL3Rate('), 'effective L3 preview is loaded from the API');
  assert.ok(src.includes('data-testid="effective-l3-preview"'));
  assert.ok(src.includes("zeroKey: 'zeroUnlimited'"));
  assert.ok(src.includes("t('resetChanges')") && src.includes("t('unsavedChanges')"));
  assert.ok(src.includes('rate-server-values'));
  for (const key of ['notSet', 'zeroUnlimited', 'serverValuesTitle', 'unitPerMinute' in en.RateLimits ? 'unitPerMinute' : 'unitPerSecond']) {
    assert.ok(en.RateLimits[key] && vi.RateLimits[key], `RateLimits.${key} parity`);
    assert.notEqual(en.RateLimits[key], vi.RateLimits[key], `RateLimits.${key} translated`);
  }
});

test('all settings tabs exist in the grouped shell including skills alias and crypto', () => {
  const layout = read('../app/[locale]/settings/layout.tsx');
  const tabs = ['general', 'rate-limits', 'anonymity', 'cve-research', 'tools', 'platforms', 'cloud', 'lab', 'skills', 'crypto', 'notifications', 'retention'];
  for (const tab of tabs) {
    assert.ok(layout.includes(`href: '/settings/${tab}'`), `settings tab ${tab} linked`);
    assert.ok(existsSync(new URL(`../app/[locale]/settings/${tab}/page.tsx`, import.meta.url)), `settings page ${tab} exists`);
  }
  assert.ok(layout.includes('SETTINGS_SECTIONS'));
  assert.ok(layout.includes('data-settings-tab={tab.key}'));
});

test('Tools separates the read-only manifest from the Callback (OAST) section and exposes no execute control', () => {
  const src = read('../components/ToolsClient.tsx');
  assert.ok(src.includes('data-testid="tool-manifest"'));
  assert.ok(src.includes('data-testid="callback-oast-section"'));
  assert.ok(src.includes("t('oastSectionTitle')"));
  const manifestStart = src.indexOf('data-testid="tool-manifest"');
  const manifestEnd = src.indexOf('</section>', manifestStart);
  assert.ok(manifestStart > 0 && manifestEnd > manifestStart);
  const manifest = src.slice(manifestStart, manifestEnd);
  assert.ok(!manifest.includes('OastSettingsCard'), 'OAST is outside the tool manifest section');
  assert.ok(!/executeTool|runTool\(|invokeTool/.test(src), 'no execute control on Tools page');
});

test('secret fields are write-only with SecretField across providers, cloud, Telegram, Tor and platforms', () => {
  const cve = read('../components/CveResearchClient.tsx');
  assert.ok(cve.includes('SecretField') && cve.includes('type="password"'));
  assert.ok(cve.includes("t('providerApiKeyOptional')"));
  assert.ok(!/value=\{initial[^}]*\.api_key\b/.test(cve));
  const cloud = read('../components/CloudLabClient.tsx');
  assert.ok(cloud.includes('SecretField'));
  assert.ok(cloud.includes("type={field.kind === 'password' ? 'password' : 'text'}"));
  const notif = read('../components/NotificationsClient.tsx');
  assert.ok(notif.includes('SecretField'));
  assert.ok(notif.includes('type="password"'));
  assert.ok(notif.includes('sanitizeErrorText('));
  assert.ok(notif.includes('data-testid="notification-redaction-preview"'));
  const anon = read('../components/AnonymityClient.tsx');
  assert.ok(anon.includes('SecretField'));
  assert.ok(anon.includes('type="password"'));
  assert.ok(anon.includes('rotatePartnerAnonymity('));
  assert.ok(anon.includes("t('honestLimits')"));
  assert.ok(!/invisible|undetectable|anonymous guaranteed/i.test(en.Anonymity.honestLimits));
  assert.match(en.Anonymity.honestLimits, /does not/i);
  const m10 = read('../components/M10AssignedTargetsPanel.tsx');
  assert.ok(m10.includes('assigned_sandbox'));
  assert.ok(m10.includes("value=\"assigned_sandbox\""));
  // The API rejects unknown fields; assigned_sandbox is derived server-side.
  assert.ok(!m10.includes('target_mode:'));
  assert.ok(!/target_mode:\s*'(?:lab|production|partner)'/.test(m10));
});

test('CVE curator one-click preset uses the recommended defaults and keeps optional keys optional', () => {
  const src = read('../components/CveResearchClient.tsx');
  assert.ok(src.includes('enableRecommendedCveResearch'));
  assert.ok(src.includes("t('curatorEnableRecommended')"));
  assert.ok(src.includes('interval_minutes: 360'));
  assert.ok(src.includes('initial_backfill_days: 30'));
  assert.ok(src.includes('max_items_per_run: 100'));
  assert.ok(src.includes('token_budget_per_run: 200000'));
  assert.ok(src.includes('enabled: true'));
  assert.ok(src.includes('enabled_sources: []'));
  assert.ok(src.includes("t('curatorSourcesDefaultHint')"));
  for (const key of ['curatorEnableRecommended', 'curatorRecommendedHint', 'curatorRecommendedEnabled', 'providerApiKeyOptional']) {
    assert.ok(en.CveResearch[key] && vi.CveResearch[key], `CveResearch.${key} parity`);
    assert.notEqual(en.CveResearch[key], vi.CveResearch[key], `CveResearch.${key} translated`);
  }
  assert.match(en.CveResearch.curatorSourcesDefaultHint, /unchecked/i);
  assert.match(en.CveResearch.curatorRecommendedHint, /optional/i);
});

test('Retention cleanup requires typed confirmation and shows a preview summary', () => {
  const src = read('../components/RetentionClient.tsx');
  assert.ok(src.includes('retention-confirm-input'));
  assert.ok(src.includes('retention-confirm-button'));
  assert.ok(src.includes("confirmText.trim() !== 'PURGE'"));
  assert.ok(src.includes('data-testid="retention-confirm-summary"'));
  assert.ok(src.includes("t('confirmDescription')") && src.includes("t('confirmPrompt')"));
  for (const key of ['confirmTitle', 'confirmDescription', 'confirmPrompt', 'confirmSummary', 'confirmInputLabel', 'confirmPurge']) {
    assert.ok(en.Retention[key] && vi.Retention[key], `Retention.${key} parity`);
    assert.notEqual(en.Retention[key], vi.Retention[key], `Retention.${key} translated`);
  }
});

test('Agent skills settings are read-only content/hash/version with no edit surface', () => {
  const panel = read('../components/CampaignSkillsPanel.tsx');
  const viewer = read('../components/CampaignSkillsViewer.tsx');
  assert.ok(viewer.includes('CampaignSkillsPanel'));
  assert.ok(panel.includes('listAgentSkills'));
  assert.ok(panel.includes("t('skillsReadOnly')"));
  assert.ok(panel.includes('skill.version') && panel.includes('skill.hash') && panel.includes('skill.content'));
  assert.ok(!/<textarea|<Input|<form|editSkill|updateSkill|deleteSkill|createSkill/i.test(panel));
  assert.ok(!/fetch\(/.test(panel));
});

test('new settings copy is translated in EN and VI without placeholders drifting', () => {
  const placeholders = (value) => [...String(value).matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const ns of ['RateLimits', 'Retention', 'Notifications', 'CveResearch', 'SettingsGeneral', 'Tools', 'M10Platforms']) {
    for (const key of Object.keys(en[ns])) {
      if (typeof en[ns][key] !== 'string') continue;
      assert.ok(typeof vi[ns][key] === 'string', `vi.${ns}.${key} missing`);
      assert.deepEqual(placeholders(vi[ns][key]), placeholders(en[ns][key]), `${ns}.${key} placeholders match`);
    }
  }
  assert.deepEqual(Object.keys(en.Anonymity).sort(), Object.keys(vi.Anonymity).sort());
});
