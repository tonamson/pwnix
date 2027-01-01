import {test} from 'node:test';
import assert from 'node:assert/strict';
import {apiPaths} from '../lib/apiPaths.mjs';

test('engagement list path pages when asked and drops a cleared search', () => {
  assert.equal(apiPaths.engagements(), '/api/v1/engagements');
  assert.equal(apiPaths.engagements({q: '', limit: 50, offset: 0}), '/api/v1/engagements?limit=50&offset=0');
  assert.equal(
    apiPaths.engagements({q: 'a b&c', limit: 50, offset: 50}),
    '/api/v1/engagements?q=a+b%26c&limit=50&offset=50',
  );
});
