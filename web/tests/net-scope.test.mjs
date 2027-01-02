import {test} from 'node:test';
import assert from 'node:assert/strict';
import {isPrivateHost} from '../lib/netScope.mjs';

test('loopback hosts are private', () => {
  assert.equal(isPrivateHost('127.0.0.1'), true);
  assert.equal(isPrivateHost('localhost'), true);
  assert.equal(isPrivateHost('::1'), true);
});

test('RFC1918 ranges are private', () => {
  assert.equal(isPrivateHost('10.0.0.5'), true);
  assert.equal(isPrivateHost('192.168.1.1'), true);
  assert.equal(isPrivateHost('172.16.0.1'), true);
  assert.equal(isPrivateHost('172.31.255.255'), true);
});

test('public hosts are not private', () => {
  assert.equal(isPrivateHost('example.com'), false);
  assert.equal(isPrivateHost('8.8.8.8'), false);
  assert.equal(isPrivateHost('172.32.0.1'), false); // just outside RFC1918
  assert.equal(isPrivateHost('11.0.0.1'), false);
});

test('accepts a URL or host:port and extracts the host', () => {
  assert.equal(isPrivateHost('http://127.0.0.1:3000/#/'), true);
  assert.equal(isPrivateHost('https://example.com/path'), false);
  assert.equal(isPrivateHost('192.168.0.9:8080'), true);
});

test('empty or junk is not private', () => {
  assert.equal(isPrivateHost(''), false);
  assert.equal(isPrivateHost('   '), false);
});
