import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync, readdirSync, statSync} from 'node:fs';
import {join} from 'node:path';

const read = (name) => readFileSync(new URL(`../components/${name}`, import.meta.url), 'utf8');
const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));

test('UI primitives use translated Common labels instead of hardcoded English', () => {
  const errorState = read('ui/ErrorState.tsx');
  const confirm = read('ui/ConfirmDialog.tsx');
  const modal = read('ui/Modal.tsx');
  const toast = read('ui/Toast.tsx');
  assert.ok(errorState.includes("useTranslations('Common')") && errorState.includes("t('errorTitle')"));
  assert.ok(errorState.includes("t('retry')"));
  assert.ok(confirm.includes("t('confirm')") && confirm.includes("t('cancel')"));
  assert.ok(modal.includes("t('close')") && modal.includes('initialFocusRef'));
  assert.ok(toast.includes("t('dismissNotification')"));
  assert.ok(!toast.includes('aria-label="Dismiss notification"'));
  assert.ok(!modal.includes("closeLabel = 'Close'"));
  assert.ok(!errorState.includes("title = 'Something went wrong'"));
});

test('sidebar group labels are not headings before the page h1', () => {
  const sidebar = read('Sidebar.tsx');
  assert.ok(!/<h2[\s>]/.test(sidebar), 'sidebar must not render h2 before the page h1');
  assert.ok(sidebar.includes('id={headingId}'), 'group label still labels the nav group');
});

test('dialogs focus their primary input and link form errors to controls', () => {
  const tokenGate = read('TokenGate.tsx');
  assert.ok(tokenGate.includes('initialFocusRef={inputRef}'));
  assert.ok(tokenGate.includes('ref={inputRef}'));
  const scope = read('ScopePolicyPanel.tsx');
  assert.ok(scope.includes('aria-describedby={ruleErrors.type ?'));
  assert.ok(scope.includes('id={`${baseId}-rule-type-error`}'));
  const providers = read('ProvidersClient.tsx');
  assert.ok(providers.includes('aria-describedby={errors.headers ?'));
  assert.ok(providers.includes("t('protocolAnthropic')"));
  assert.ok(providers.includes('protocolText(provider.protocol)'));
  assert.ok(providers.includes('authStyleText(provider.auth_style)'));
});

test('run view and logs translate enum values and announce live changes', () => {
  const runView = read('RunView.tsx');
  const runLib = readFileSync(new URL('../lib/run.ts', import.meta.url), 'utf8');
  assert.ok(runView.includes("useTranslations('Events')"));
  assert.ok(runView.includes('translatedLabels(EVENT_KIND_LABEL_KEYS, tEvents)'));
  assert.ok(runView.includes('eventKindText(event.kind)'));
  assert.ok(runLib.includes('run_completed: \'kindRunCompleted\''));
  assert.ok(runLib.includes('node_started: \'kindNodeStarted\''));
  assert.ok(runView.includes('caseStatusText(item.status)'));
  assert.ok(runView.includes('caseStatusText(report.status)'));
  assert.ok(runView.includes('nodeInspectorAnnouncement'));
  assert.ok(runView.includes('pickReportFromCaseItems(caseList)'));
  assert.ok(runLib.includes('export function pickReportFromCaseItems'));
  assert.ok(!runView.includes('getRunReportOrNull'), 'RunView derives report from case items without a 404');
  assert.ok(runView.includes("roleText(node.agent_role)"));

  const reports = read('ReportsClient.tsx');
  assert.ok(reports.includes('pickReportFromCaseItems(caseList)'));
  assert.ok(!reports.includes('getRunReportOrNull'), 'Reports derives report from case items without a 404');

  const logs = read('LogsClient.tsx');
  assert.ok(logs.includes("useTranslations('Events')"));
  assert.ok(logs.includes('eventKindText(ev.kind)'));
  assert.ok(logs.includes('actorTypeText(ev.actor_type)'));
  assert.ok(logs.includes('aria-live="polite"'));

  const general = read('GeneralClient.tsx');
  assert.ok(general.includes('aria-live="polite"'));
  assert.ok(general.includes("t('healthDegraded')") && general.includes("t('healthUnhealthy')"));
  assert.ok(!general.includes('{healthStatus}</code>'), 'raw health status is not rendered');
});

test('no component or page uses dangerous raw HTML', () => {
  const roots = [
    new URL('../components/', import.meta.url).pathname,
    new URL('../app/', import.meta.url).pathname,
  ];
  const files = [];
  function walk(dir) {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) walk(full);
      else if (full.endsWith('.tsx') || full.endsWith('.ts')) files.push(full);
    }
  }
  for (const root of roots) walk(root);
  assert.ok(files.length > 0);
  for (const file of files) {
    const source = readFileSync(file, 'utf8');
    assert.ok(!source.includes('dangerouslySetInnerHTML'), `${file} uses raw HTML injection`);
  }
});

test('table wrappers contain absolute children and dashboard grid items can shrink', () => {
  const table = read('ui/Table.tsx');
  assert.ok(table.includes('relative w-full overflow-x-auto'), 'table scroll wrapper is positioned');
  const dashboard = read('DashboardClient.tsx');
  assert.ok(dashboard.includes('min-w-0 lg:col-span-2'));
  assert.ok(dashboard.includes('min-w-0 space-y-6'));
});

test('common and event message keys exist in both locales', () => {
  for (const key of ['close', 'cancel', 'confirm', 'retry', 'errorTitle', 'dismissNotification']) {
    assert.ok(en.Common[key] && vi.Common[key], `Common.${key} missing`);
  }
  for (const key of [
    'kindRunCreated',
    'kindRunStatus',
    'kindToolCall',
    'kindProviderCall',
    'kindKnowledgeBaseHit',
    'actorOperator',
    'actorSystem',
  ]) {
    assert.ok(en.Events[key] && vi.Events[key], `Events.${key} missing`);
  }
});
