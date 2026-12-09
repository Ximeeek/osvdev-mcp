#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateRepository } from './validate-hub.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const manifest = JSON.parse(await readFile(new URL('../xim3k-hub.json', import.meta.url), 'utf8'));
await validateRepository(root, { built: true });
const temporary = await mkdtemp(path.join(os.tmpdir(), 'osvdev-health-'));
const cwd = path.join(temporary, 'durable');
const { mkdir } = await import('node:fs/promises');
await mkdir(cwd);
// Prove discovery does not merely get lucky with online network access. This
// preload throws on fetch and forbids helper processes in the server itself.
const preload = path.join(temporary, 'offline.cjs');
await writeFile(preload, `globalThis.fetch=()=>{throw Error('OFFLINE_HEALTH_FETCH_FORBIDDEN')};
const cp=require('node:child_process');cp.spawn=()=>{throw Error('OFFLINE_HEALTH_CHILD_FORBIDDEN')};
require('node:module').syncBuiltinESMExports();\n`);
let child;
let stderr = '';
let totalBytes = 0;
let line = '';
let toolCount = 0;
try {
  const env = { ...process.env };
  for (const key of Object.keys(env)) if (key.startsWith('OSVDEV_')) delete env[key];
  Object.assign(env, manifest.launch.env);
  env.NODE_OPTIONS = '';
  const args = ['--require', preload, path.join(root, manifest.launch.entrypoint), ...(manifest.launch.args ?? [])];
  child = spawn(process.execPath, args, { cwd, env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  const pending = new Map();
  let nextId = 0;
  let fatal;
  const deadline = setTimeout(() => fail(new Error('MCP discovery exceeded the shared 45-second deadline.')), 45_000);
  const fail = error => { fatal = error; for (const entry of pending.values()) entry.reject(error); pending.clear(); child.kill(); };
  child.once('error', fail);
  child.stderr.on('data', chunk => { stderr += chunk.toString(); if (stderr.length > 16384) fail(new Error('Unexpected stderr output.')); });
  child.stdout.on('data', chunk => {
    totalBytes += chunk.length;
    if (totalBytes > 8 * 1024 * 1024) return fail(new Error('Discovery exceeded its total stdout budget.'));
    line += chunk.toString();
    for (;;) {
      const end = line.indexOf('\n'); if (end < 0) break;
      const raw = line.slice(0, end).replace(/\r$/, ''); line = line.slice(end + 1);
      if (!raw || Buffer.byteLength(raw) > 2 * 1024 * 1024) return fail(new Error('Invalid or oversized JSON-RPC stdout line.'));
      let value; try { value = JSON.parse(raw); } catch { return fail(new Error('Non-JSON output on MCP stdout.')); }
      if (value.jsonrpc !== '2.0') return fail(new Error('Non-protocol output on MCP stdout.'));
      if (value.id !== undefined) {
        const entry = pending.get(value.id);
        if (!entry) return fail(new Error('Unexpected JSON-RPC response ID.'));
        pending.delete(value.id);
        value.error ? entry.reject(new Error(JSON.stringify(value.error))) : entry.resolve(value.result);
      }
    }
    if (Buffer.byteLength(line) > 2 * 1024 * 1024) fail(new Error('Unterminated oversized protocol line.'));
  });
  child.once('exit', code => { if (pending.size) fail(new Error('MCP exited during discovery: ' + code)); });
  const request = (method, params = {}) => new Promise((resolve, reject) => {
    if (fatal) return reject(fatal);
    const id = ++nextId; pending.set(id, { resolve, reject }); child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  });
  try {
    const init = await request('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'xim3k-hub-health', version: '1' } });
    assert.equal(typeof init.protocolVersion, 'string');
    assert.ok(init.capabilities?.tools);
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
    const names = new Set();
    let cursor;
    for (let page = 0; page < 50; page++) {
      const listed = await request('tools/list', cursor ? { cursor } : {});
      assert.ok(Array.isArray(listed.tools));
      for (const tool of listed.tools) {
        assert.ok(typeof tool.name === 'string' && tool.name.trim()); assert.ok(!names.has(tool.name)); names.add(tool.name);
      }
      assert.ok(names.size <= 10_000);
      cursor = listed.nextCursor;
      if (!cursor) break;
    }
    assert.ok(!cursor, 'Discovery pagination exceeded 50 pages.');
    toolCount = names.size;
    assert.ok(toolCount >= manifest.health.minimumTools);
    const status = await request('tools/call', { name: 'source_status', arguments: {} });
    assert.equal(status.structuredContent.networkChecked, false);
    assert.equal(status.structuredContent.requests, 0);
    assert.equal(status.structuredContent.helper.preparing, false);
    assert.equal(status.structuredContent.helper.ownedProcess, false);
    const guide = await request('resources/read', { uri: 'osvdev://research-guide' });
    assert.ok(guide.contents[0].text.includes('OSV'));
    assert.equal(stderr, '');
    assert.deepEqual(await readdir(cwd), []);
  } finally { clearTimeout(deadline); }
  child.stdin.end();
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { child.kill(); reject(new Error('MCP did not exit after stdin closed.')); }, 5000);
    child.once('exit', code => { clearTimeout(timer); code === 0 ? resolve() : reject(new Error('MCP exit was not clean.')); });
  });
  console.log(JSON.stringify({ ok: true, protocolRequested: '2024-11-05', tools: toolCount, stdoutBytes: totalBytes,
    offlineFetchBlocked: true, childProcessesBlocked: true, durableCwdUntouched: true, cleanExit: true }, null, 2));
} finally {
  if (child && child.exitCode === null) child.kill();
  await rm(temporary, { recursive: true, force: true });
}
