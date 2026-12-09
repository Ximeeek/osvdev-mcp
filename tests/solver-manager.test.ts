import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readConfig } from '../src/config.js';
import { SolverManager } from '../src/solver-manager.js';

test('existing pinned helper is reused without installing or claiming ownership', async () => {
  const helper = new SolverManager(readConfig({ OSVDEV_SOLVER_AUTO_START: 'false' }), (async () => new Response(JSON.stringify({ msg: 'FlareSolverr is ready!', version: '3.5.2' }), { headers: { 'content-type': 'application/json' } })) as typeof fetch);
  try {
    assert.equal(helper.status().ready, false);
    const result = await helper.prepareAccess(); assert.equal(result.reused, true);
    assert.equal(helper.status().ownedProcess, false); assert.equal(helper.status().ready, true);
  } finally { await helper.close(); }
});

test('wrong peer and version fail with sanitized helper errors', async () => {
  for (const response of [new Response('secret', { headers: { 'content-type': 'text/html' } }), new Response(JSON.stringify({ msg: 'FlareSolverr is ready!', version: '0.0.0' }), { headers: { 'content-type': 'application/json' } })]) {
    const helper = new SolverManager(readConfig({ OSVDEV_SOLVER_AUTO_START: 'false' }), (async () => response) as typeof fetch);
    try { await assert.rejects(helper.prepareAccess(), (error: unknown) => !String(error).includes('secret')); }
    finally { await helper.close(); }
  }
});

test('helper preparation cancellation bounds a nonconforming local peer', async () => {
  const helper = new SolverManager(readConfig({ OSVDEV_SOLVER_AUTO_START: 'false' }), (() => new Promise(() => {})) as typeof fetch);
  const controller = new AbortController();
  const reading = helper.prepareAccess(controller.signal); controller.abort();
  await assert.rejects(reading, { code: 'CANCELLED' });
  await helper.close(); assert.equal(helper.status().ready, false);
});

test('late helper readiness after cancellation is discarded without restoring ready state', async () => {
  let finish!: (value: Response) => void;
  const helper = new SolverManager(readConfig({ OSVDEV_SOLVER_AUTO_START: 'false' }), (() => new Promise(resolve => { finish = resolve; })) as typeof fetch);
  const controller = new AbortController();
  const reading = helper.prepareAccess(controller.signal); controller.abort();
  await assert.rejects(reading, { code: 'CANCELLED' });
  finish(new Response(JSON.stringify({ msg: 'FlareSolverr is ready!', version: '3.5.2' }), { headers: { 'content-type': 'application/json' } }));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(helper.status().ready, false);
  await helper.close();
});


test('unsupported-platform automatic preparation never installs or claims ownership', async () => {
  const descriptor = Object.getOwnPropertyDescriptor(process, 'platform')!;
  Object.defineProperty(process, 'platform', { ...descriptor, value: 'linux' });
  const helper = new SolverManager(readConfig({ OSVDEV_SOLVER_AUTO_START: 'true' }), (async () => { throw new Error('offline'); }) as typeof fetch);
  try { await assert.rejects(helper.prepareAccess(), { code: 'SOLVER_UNAVAILABLE' }); assert.equal(helper.status().ownedProcess, false); }
  finally { Object.defineProperty(process, 'platform', descriptor); await helper.close(); }
});
