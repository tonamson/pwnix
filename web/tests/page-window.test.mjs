import test from 'node:test';
import assert from 'node:assert/strict';
import {pageWindow} from '../lib/pageWindow.mjs';

test('empty list is one page, zero-width window', () => {
  assert.deepEqual(pageWindow(0, 1, 25), {page: 1, pages: 1, start: 0, end: 0});
});

test('list smaller than a page fits on page 1', () => {
  assert.deepEqual(pageWindow(10, 1, 25), {page: 1, pages: 1, start: 0, end: 10});
});

test('second page offsets by pageSize and ends at total', () => {
  assert.deepEqual(pageWindow(60, 2, 25), {page: 2, pages: 3, start: 25, end: 50});
});

test('last partial page ends at total', () => {
  assert.deepEqual(pageWindow(60, 3, 25), {page: 3, pages: 3, start: 50, end: 60});
});

test('page past the end clamps to the last page (list shrank)', () => {
  assert.deepEqual(pageWindow(10, 5, 25), {page: 1, pages: 1, start: 0, end: 10});
  assert.deepEqual(pageWindow(60, 9, 25), {page: 3, pages: 3, start: 50, end: 60});
});

test('page below 1 clamps to 1', () => {
  assert.deepEqual(pageWindow(60, 0, 25), {page: 1, pages: 3, start: 0, end: 25});
});
