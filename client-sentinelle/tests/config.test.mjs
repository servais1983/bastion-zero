import assert from 'node:assert/strict';
import test from 'node:test';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';

const source = await readFile('config.js', 'utf8');
const context = { URL };
context.globalThis = context;
vm.runInNewContext(source, context);
const { normalizeApiBaseUrl, DEFAULT_API_BASE_URL } = context.BastionConfig;

test('uses the production API by default', () => {
  assert.equal(normalizeApiBaseUrl(''), DEFAULT_API_BASE_URL);
});

test('normalizes trailing slashes', () => {
  assert.equal(normalizeApiBaseUrl('https://example.com/api/v1///'), 'https://example.com/api/v1');
});

test('allows local HTTP development', () => {
  assert.equal(normalizeApiBaseUrl('http://localhost:8000/api/v1'), 'http://localhost:8000/api/v1');
});

test('rejects insecure remote APIs', () => {
  assert.throws(() => normalizeApiBaseUrl('http://example.com/api/v1'));
});
