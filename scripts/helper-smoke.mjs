#!/usr/bin/env node
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { OsvClient } from '../dist/service.js';
import { Transport } from '../dist/transport.js';
import { readConfig } from '../dist/config.js';

// Deliberate opt-in: first Windows invocation downloads the pinned helper. Keep
// the verified installation for reruns; never put it inside immutable source.
const dataDir = process.env.OSVDEV_DATA_DIR || await mkdtemp(path.join(os.tmpdir(), 'osvdev-helper-'));
const endpoint = process.env.OSVDEV_SOLVER_URL || 'http://127.0.0.1:8197/v1';
const config = readConfig({ ...process.env, OSVDEV_DATA_DIR: dataDir, OSVDEV_SOLVER_URL: endpoint,
  OSVDEV_TRANSPORT: 'solver', OSVDEV_OPERATION_TIMEOUT_MS: '300000' });
const client = new OsvClient(new Transport(config));
const report = { generatedAt: new Date().toISOString(), mode: 'real local helper against public OSV HTML', runtime: process.version,
  platform: process.platform, source: 'https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q', cloudflareChallengeObserved: false };
try {
  await client.execute('prepare_access');
  const result = await client.execute('get_vulnerability', { id: 'GHSA-jfh8-c2jp-5v3q', fresh: true, maxContentChars: 1000 });
  assert.equal(result.source.transport, 'solver_html'); assert.equal(result.source.httpStatus, null);
  assert.equal(result.id, 'GHSA-jfh8-c2jp-5v3q'); assert.ok(result.aliases.includes('CVE-2021-44228'));
  const search = await client.execute('search_vulnerabilities', { query: 'log4j', fresh: true });
  assert.equal(search.items.length, 16); assert.equal(search.source.transport, 'solver_html');
  report.ok = true; report.verifiedAdvisory = result.id; report.nativeSearchItems = search.items.length;
  report.limitations = ['No actual live challenge was encountered.', 'Browser helper native after-cursor continuation is unsupported; direct HTTP supplies the required Turbo-Frame header.'];
  const outputIndex = process.argv.indexOf('--output');
  if (outputIndex !== -1) await writeFile(process.argv[outputIndex + 1], JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify(report, null, 2));
} catch (error) {
  console.error(JSON.stringify({ ok: false, code: error.code, message: error.message })); process.exitCode = 1;
} finally { await client.close(); }
