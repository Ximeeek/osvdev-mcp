import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { readConfig } from '../src/config.js';
import { AppError } from '../src/errors.js';

test('configuration defaults are keyless and use a cwd-relative durable directory', () => {
  const config = readConfig({});
  assert.equal(config.mode, 'auto');
  assert.equal(config.solverURL, 'http://127.0.0.1:8191/v1');
  assert.equal(config.dataDir, path.resolve('.osvdev-mcp'));
  assert.equal(config.cacheTtlMs, 60_000);
  assert.equal(config.operationTimeoutMs, 180_000);
});

test('invalid modes, bounds, booleans and relative state are rejected without echoing input', () => {
  for (const env of [
    { OSVDEV_TRANSPORT: 'bad-secret' }, { OSVDEV_TIMEOUT_MS: 'no-secret' },
    { OSVDEV_OPERATION_TIMEOUT_MS: '999999999' }, { OSVDEV_CACHE_TTL_MS: '-1' },
    { OSVDEV_SOLVER_AUTO_START: 'yes-secret' }, { OSVDEV_DATA_DIR: 'relative-secret' },
  ]) {
    assert.throws(() => readConfig(env), (error: unknown) => {
      assert.ok(error instanceof AppError); assert.equal(error.code, 'INVALID_CONFIGURATION');
      assert.ok(!error.message.includes('secret')); return true;
    });
  }
});

test('helper endpoint is loopback-only with no credentials, suffixes, or query', () => {
  for (const endpoint of [
    'https://127.0.0.1:8191/v1', 'http://example.org/v1', 'http://127.0.0.2/v1',
    'http://secret@localhost:8191/v1', 'http://localhost:8191/v1?token=secret',
    'http://localhost:8191/v1#secret', 'http://localhost:8191/v1/extra',
  ]) assert.throws(() => readConfig({ OSVDEV_SOLVER_URL: endpoint }), { code: 'INVALID_CONFIGURATION' });
  assert.equal(readConfig({ OSVDEV_SOLVER_URL: 'http://[::1]:8912/v1/' }).solverURL, 'http://[::1]:8912/v1');
});
