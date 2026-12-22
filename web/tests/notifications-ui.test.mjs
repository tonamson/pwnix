import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {apiPaths} from '../lib/apiPaths.mjs';
import {
  NOTIFICATION_EVENTS,
  NOTIFICATION_SEVERITIES,
  channelChatIDsCount,
  formatChatIDsForForm,
  maskedTokenText,
  notificationEventLabelKey,
  notificationSeverityLabelKey,
  notificationStatusLabelKey,
  parseChatIDsInput,
  parseChatIDsJSON,
  parseJSONStringArray,
  parseStringListInput,
  sanitizeErrorText,
  validateNotificationForm,
} from '../lib/notificationsUi.mjs';

const read = (relative) => readFileSync(new URL(relative, import.meta.url), 'utf8');
const exists = (relative) => existsSync(new URL(relative, import.meta.url));
const readJSON = (relative) => JSON.parse(read(relative));

const en = readJSON('../messages/en.json');
const vi = readJSON('../messages/vi.json');
const client = read('../components/NotificationsClient.tsx');
const page = read('../app/[locale]/settings/notifications/page.tsx');
const layout = read('../app/[locale]/settings/layout.tsx');
const api = read('../lib/api.ts');
const types = read('../lib/types.ts');
const pathsDts = read('../lib/apiPaths.d.mts');
const spec = read('../e2e/notifications.spec.ts');

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([key, value]) => {
    const path = prefix ? `${prefix}.${key}` : key;
    return value && typeof value === 'object' && !Array.isArray(value)
      ? flatten(value, path)
      : [path];
  });
}

test('notification API paths encode ids and expose settings, test, deliveries, chain endpoints', () => {
  assert.equal(apiPaths.notificationSettings(), '/api/v1/settings/notifications');
  assert.equal(
    apiPaths.notificationChannel('ch/1'),
    '/api/v1/settings/notifications/ch%2F1',
  );
  assert.equal(
    apiPaths.notificationChannelTest('ch/1'),
    '/api/v1/settings/notifications/ch%2F1/test',
  );
  assert.equal(
    apiPaths.notificationDeliveries('ch/1', {limit: 20}),
    '/api/v1/settings/notifications/ch%2F1/deliveries?limit=20',
  );
  assert.equal(apiPaths.notificationDeliveries('ch-1'), '/api/v1/settings/notifications/ch-1/deliveries');
  for (const key of [
    'notificationSettings',
    'notificationChannel',
    'notificationChannelTest',
    'notificationDeliveries',
    'runChains',
    'findingChains',
    'chainVerify',
    'chainReject',
  ]) {
    assert.ok(pathsDts.includes(`${key}:`), `apiPaths.d.mts declares ${key}`);
  }
  assert.ok(pathsDts.includes('NotificationDeliveriesQuery'));
});

test('API client and types mirror the notifications and chain DTOs', () => {
  for (const fn of [
    'listNotificationChannels',
    'createNotificationChannel',
    'updateNotificationChannel',
    'deleteNotificationChannel',
    'testNotificationChannel',
    'listNotificationDeliveries',
    'listRunChains',
    'listFindingChains',
    'createFindingChain',
    'verifyChain',
    'rejectChain',
  ]) {
    assert.ok(
      new RegExp(`export (?:async )?function ${fn}\\(`).test(api),
      `api exports ${fn}`,
    );
  }
  for (const endpoint of [
    'apiPaths.notificationSettings()',
    'apiPaths.notificationChannel(id)',
    'apiPaths.notificationChannelTest(id)',
    'apiPaths.notificationDeliveries(id',
    'apiPaths.runChains(runId)',
    'apiPaths.findingChains(findingId)',
    'apiPaths.chainVerify(id)',
    'apiPaths.chainReject(id)',
  ]) {
    assert.ok(api.includes(endpoint), `api uses ${endpoint}`);
  }
  for (const typeName of [
    'MaskedNotificationChannel',
    'NotificationChannelCreateInput',
    'NotificationChannelUpdateInput',
    'NotificationDelivery',
    'NotificationTestResponse',
    'FindingChain',
    'FindingChainStep',
    'FindingChainWithSteps',
    'FindingChainVerifyInput',
  ]) {
    assert.ok(types.includes(`export type ${typeName}`), `types declares ${typeName}`);
  }
  for (const field of [
    'token_set',
    'token_masked',
    'chat_ids_json',
    'min_severity',
    'notify_on_json',
    'engagement_filter_json',
  ]) {
    assert.ok(types.includes(field), `types includes ${field}`);
  }
});

test('notification form helpers parse chat IDs, events, payloads and redact errors', () => {
  assert.ok(NOTIFICATION_SEVERITIES.includes('info'));
  assert.deepEqual(NOTIFICATION_EVENTS, [
    'new_finding',
    'finding_verified',
    'chain_created',
    'chain_upgraded',
  ]);

  assert.deepEqual(parseChatIDsInput('123, -100123\n456, 123'), {
    ok: true,
    ids: [123, -100123, 456],
  });
  assert.deepEqual(parseChatIDsInput('  '), {ok: false, errorKey: 'chatIDsRequired'});
  assert.deepEqual(parseChatIDsInput('abc'), {ok: false, errorKey: 'chatIDsInvalid'});
  assert.deepEqual(parseChatIDsInput('0'), {ok: false, errorKey: 'chatIDsInvalid'});
  assert.deepEqual(parseChatIDsInput('12.5'), {ok: false, errorKey: 'chatIDsInvalid'});
  const tooMany = Array.from({length: 21}, (_, index) => String(1000 + index)).join(',');
  assert.deepEqual(parseChatIDsInput(tooMany), {ok: false, errorKey: 'chatIDsTooMany'});

  assert.deepEqual(parseStringListInput('eng-1, eng-2\n eng-1 ,, '), ['eng-1', 'eng-2']);
  assert.deepEqual(parseJSONStringArray('["new_finding","chain_created","",4]'), [
    'new_finding',
    'chain_created',
  ]);
  assert.deepEqual(parseJSONStringArray('not json'), []);
  assert.deepEqual(parseJSONStringArray('{"a":1}'), []);
  assert.deepEqual(parseChatIDsJSON('[123,"-100456",0,"bad"]'), [123, -100456]);

  assert.equal(channelChatIDsCount({chat_ids_json: '[123, 456]'}), 2);
  assert.equal(channelChatIDsCount({chat_ids_json: 'broken'}), 0);
  assert.equal(formatChatIDsForForm({chat_ids_json: '["123","-100456"]'}), '123, -100456');

  assert.equal(maskedTokenText({token_set: true, token_masked: '****'}), '****');
  assert.equal(
    maskedTokenText({token_set: true, token_masked: '123456:RAW_TOKEN_SENTINEL'}),
    '****',
    'never trusts a raw token_masked field',
  );
  assert.equal(maskedTokenText({token_set: false, token_masked: ''}), '—');

  const form = {
    name: 'Ops',
    bot_token: '123456:AAH_secret-token',
    chat_ids_text: '111, 222',
    min_severity: 'medium',
    notify_on: ['new_finding', 'chain_upgraded'],
    engagement_filter_text: 'eng-1\neng-2',
    enabled: true,
  };
  const create = validateNotificationForm(form, 'create');
  assert.equal(create.ok, true);
  assert.deepEqual(create.payload, {
    name: 'Ops',
    kind: 'telegram',
    bot_token: '123456:AAH_secret-token',
    chat_ids: [111, 222],
    enabled: true,
    min_severity: 'medium',
    notify_on: ['new_finding', 'chain_upgraded'],
    engagement_filter: ['eng-1', 'eng-2'],
  });

  const edit = validateNotificationForm({...form, bot_token: ''}, 'edit');
  assert.equal(edit.ok, true);
  assert.ok(!('bot_token' in edit.payload), 'blank edit token is omitted');
  assert.deepEqual(edit.payload.chat_ids, [111, 222]);

  const missing = validateNotificationForm(
    {...form, name: ' ', bot_token: '', chat_ids_text: '', notify_on: [], min_severity: 'bad'},
    'create',
  );
  assert.equal(missing.ok, false);
  assert.equal(missing.errors.name, 'nameRequired');
  assert.equal(missing.errors.bot_token, 'botTokenRequired');
  assert.equal(missing.errors.chat_ids, 'chatIDsRequired');
  assert.equal(missing.errors.notify_on, 'notifyOnRequired');
  assert.equal(missing.errors.min_severity, 'minSeverityInvalid');

  const badToken = validateNotificationForm({...form, bot_token: 'not-a-token'}, 'create');
  assert.equal(badToken.ok, false);
  assert.equal(badToken.errors.bot_token, 'tokenInvalid');

  const badFilter = validateNotificationForm(
    {...form, engagement_filter_text: Array.from({length: 101}, (_, i) => `eng-${i}`).join(',')},
    'create',
  );
  assert.equal(badFilter.ok, false);
  assert.equal(badFilter.errors.engagement_filter, 'engagementFilterInvalid');

  assert.equal(notificationSeverityLabelKey('critical'), 'severityCritical');
  assert.equal(notificationEventLabelKey('chain_upgraded'), 'eventChainUpgraded');
  assert.equal(notificationStatusLabelKey('sent'), 'statusSent');

  const secret = '123456:AAH_secret-token';
  const sanitized = sanitizeErrorText(`Telegram bot${secret} failed with ${secret}\nsecond line`, 48);
  assert.ok(!sanitized.includes(secret), 'raw token is redacted');
  assert.ok(sanitized.includes('[REDACTED]'));
  assert.ok(sanitized.length <= 48);
  assert.ok(!sanitized.includes('\n'));
});

test('Notifications settings page is static-export safe and wired into the settings tabs', () => {
  assert.ok(exists('../app/[locale]/settings/notifications/page.tsx'));
  assert.ok(page.includes("from '@/components/NotificationsClient'"));
  assert.ok(page.includes('setRequestLocale(locale)'));
  assert.ok(!page.includes('useSearchParams'));
  assert.ok(!page.includes('fetch('));
  assert.ok(!/\[[a-zA-Z]+\]/.test(page.replace('[locale]', '')), 'no dynamic route segment');
  assert.ok(!exists('../app/[locale]/settings/notifications/[id]/page.tsx'));

  assert.ok(layout.includes("href: '/settings/notifications'"));
  assert.ok(layout.includes("labelKey: 'tabNotifications'"));
  assert.ok(
    layout.includes("pathname.startsWith('/settings/notifications/')"),
    'notifications tab active matcher is present',
  );
  assert.ok(en.Settings.tabNotifications && vi.Settings.tabNotifications);
  assert.notEqual(en.Settings.tabNotifications, vi.Settings.tabNotifications);
});

test('NotificationsClient implements masked list, write-only modal, test results, deliveries and confirms', () => {
  assert.ok(client.startsWith("'use client';"));
  for (const marker of [
    "useTranslations('Notifications')",
    'listNotificationChannels(',
    'createNotificationChannel(',
    'updateNotificationChannel(',
    'deleteNotificationChannel(',
    'testNotificationChannel(',
    'listNotificationDeliveries(',
    'validateNotificationForm(',
    'maskedTokenText(',
    'sanitizeErrorText(',
    'channelChatIDsCount(',
    'formatChatIDsForForm(',
    'type="password"',
    'autoComplete="off"',
    "t('tokenPlaceholderEdit')",
    "t('tokenHintEdit')",
    "t('tokenHintCreate')",
    'data-testid="notifications-settings"',
    'data-testid="notification-channel-card"',
    'data-testid="notification-token-masked"',
    'data-testid="notification-channel-form"',
    'data-testid="notification-test-results"',
    'data-testid="notification-deliveries"',
    "t('minSeverity')",
    "t('notifyOn')",
    "t('engagementFilter')",
    "t('enabledToggle')",
    'ConfirmDialog',
    'Modal',
    "t('confirmDeleteTitle')",
    "t('deliveriesHint'",
    'limit:',
    "t('statusQueued')",
    "t('statusRetrying')",
    "t('statusSent')",
    "t('statusFailed')",
    "t('statusSkipped')",
    "t('eventNewFinding')",
    "t('eventFindingVerified')",
    "t('eventChainCreated')",
    "t('eventChainUpgraded')",
  ]) {
    assert.ok(client.includes(marker), `NotificationsClient includes ${marker}`);
  }
  assert.ok(client.includes("queryParam('channel')"), 'selected channel is query-param driven');
  assert.ok(client.includes('history.replaceState'), 'selection keeps static query params');
  assert.ok(!client.includes('dangerouslySetInnerHTML'));
  assert.ok(!client.includes('useSearchParams'));
  assert.ok(!client.includes('localStorage'));
  assert.ok(!client.includes('console.log'));
  assert.ok(!client.includes('token_masked'), 'UI never reads the token_masked field as display source');
  assert.ok(!client.includes('bot_token_encrypted'), 'UI never references ciphertext');
  assert.ok(!client.includes('tokenSet &&'), 'mask helper is used rather than inline token access');
});

test('notification EN/VI keys have parity and independent translations', () => {
  assert.ok(en.Notifications && typeof en.Notifications === 'object');
  assert.ok(vi.Notifications && typeof vi.Notifications === 'object');
  assert.deepEqual(flatten(vi.Notifications).sort(), flatten(en.Notifications).sort());
  for (const key of [
    'title',
    'subtitle',
    'addChannel',
    'minSeverity',
    'tokenHintEdit',
    'deliveriesTitle',
    'statusSent',
    'eventChainUpgraded',
    'securityNotice',
  ]) {
    assert.ok(typeof en.Notifications[key] === 'string' && en.Notifications[key].trim() !== '');
    assert.ok(typeof vi.Notifications[key] === 'string' && vi.Notifications[key].trim() !== '');
    assert.notEqual(en.Notifications[key], vi.Notifications[key], `${key} translated`);
  }
});

test('notifications Playwright spec covers EN/VI settings, raw token masking, create/test/delete and sanitized errors', () => {
  for (const marker of [
    "from '@playwright/test'",
    "page.route('**/api/v1/**'",
    'PWNIX_WEB_BROWSER_SMOKE',
    'EXPORT_READY',
    '/en/settings/notifications',
    '/vi/settings/notifications',
    '/api/v1/settings/notifications',
    '/test',
    '/deliveries',
    '****',
    'RAW_TOKEN_SENTINEL',
    'notification-channel-card',
    'notification-token-masked',
    'notification-test-results',
    'notification-deliveries',
    'EN.Notifications.edit',
    'EN.Notifications.test',
    'EN.Notifications.delete',
    'EN.Notifications.create',
    'VI.Notifications.title',
  ]) {
    assert.ok(spec.includes(marker), `notifications.spec.ts includes ${marker}`);
  }
});
