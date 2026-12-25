import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const component = readFileSync(
  new URL('../components/CveResearchClient.tsx', import.meta.url),
  'utf8',
);
const types = readFileSync(new URL('../lib/types.ts', import.meta.url), 'utf8');
const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));

const OSINT_KINDS = ['crtsh', 'urlscan', 'shodan', 'censys', 'securitytrails'];
const DEFAULT_BASE = {
  crtsh: 'https://crt.sh',
  urlscan: 'https://urlscan.io',
  shodan: 'https://api.shodan.io',
  censys: 'https://search.censys.io',
  securitytrails: 'https://api.securitytrails.com',
};
const LABEL_KEYS = {
  crtsh: 'kindCrtsh',
  urlscan: 'kindUrlscan',
  shodan: 'kindShodan',
  censys: 'kindCensys',
  securitytrails: 'kindSecuritytrails',
};

test('OSINT provider kinds are offered in the CVE research settings component', () => {
  for (const kind of OSINT_KINDS) {
    assert.ok(
      component.includes(`'${kind}'`),
      `PROVIDER_KINDS should include ${kind}`,
    );
    assert.ok(
      component.includes(DEFAULT_BASE[kind]),
      `DEFAULT_BASE_URLS should include ${kind} default ${DEFAULT_BASE[kind]}`,
    );
    assert.ok(
      component.includes(LABEL_KEYS[kind]),
      `KIND_LABEL_KEYS should map ${kind} -> ${LABEL_KEYS[kind]}`,
    );
  }
  // Censys combined-key hint and OSINT kind hint are wired.
  assert.ok(component.includes('providerApiKeyHintCensys'));
  assert.ok(component.includes('providerKindOsintHint'));
  // Static-export/safety invariants preserved.
  assert.ok(!component.includes('dangerouslySetInnerHTML'));
});

test('IntelProviderKind union includes the OSINT kinds', () => {
  for (const kind of OSINT_KINDS) {
    assert.ok(types.includes(`'${kind}'`), `types.ts union missing ${kind}`);
  }
});

test('EN/VI messages define OSINT kind labels and hints with parity', () => {
  for (const kind of OSINT_KINDS) {
    const key = LABEL_KEYS[kind];
    assert.ok(en.CveResearch[key], `en CveResearch.${key} missing`);
    assert.ok(vi.CveResearch[key], `vi CveResearch.${key} missing`);
  }
  for (const key of ['providerApiKeyHintCensys', 'providerKindOsintHint']) {
    assert.ok(en.CveResearch[key], `en CveResearch.${key} missing`);
    assert.ok(vi.CveResearch[key], `vi CveResearch.${key} missing`);
  }
});
