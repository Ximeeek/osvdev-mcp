import assert from 'node:assert/strict';
import { readFile, mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { validateManifest, validateSetup, validateProfile, readBoundedJson, validateRepository } from '../scripts/validate-hub.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const manifest = JSON.parse(await readFile(path.join(root, 'xim3k-hub.json'), 'utf8'));
const setup = JSON.parse(await readFile(path.join(root, 'xim3k-hub.setup.json'), 'utf8'));

test('committed manifest declares offline stdio discovery and current hub schema', () => {
  assert.equal(validateManifest(manifest), manifest);
  assert.equal(manifest.id, 'osvdev');
  assert.equal(manifest.runtime.minimumMajor, 22);
  assert.equal(manifest.launch.entrypoint, 'dist/server.js');
  assert.deepEqual(manifest.launch.args, []);
  assert.equal(manifest.health.minimumTools, 16);
  assert.equal(manifest.launch.env.OSVDEV_OPERATION_TIMEOUT_MS, '180000');
});

test('manifest rejects unknown fields at every object level', () => {
  for (const section of [null, 'runtime', 'install', 'launch', 'health']) {
    const value = structuredClone(manifest);
    (section ? value[section] : value).extra = true;
    assert.throws(() => validateManifest(value), /unsupported field/);
  }
});

test('manifest rejects identity, runtime, installation and unsafe path changes', () => {
  const changes: ((value: any) => void)[] = [
    value => { value.schemaVersion = 2; },
    value => { value.id = 'stackoverflow'; },
    value => { value.category = 'other'; },
    value => { value.runtime.kind = 'python'; },
    value => { value.runtime.minimumMajor = 21; },
    value => { value.runtime.minimumMajor = 22.5; },
    value => { value.runtime.minimumMajor = 101; },
    value => { value.install.packageManager = 'bun'; },
    value => { value.install.frozenLockfile = false; },
    value => { value.install.buildScript = 'prepare'; },
    value => { value.install.packageManagerVersion = 12; },
    value => { value.launch.args = ['\n']; },
    value => { value.launch.args = Array(21).fill('x'); },
    value => { value.launch.args = ['é'.repeat(501)]; },
    value => { value.health.minimumTools = 0; },
    value => { value.health.minimumTools = 10001; },
    value => { value.health.minimumTools = '16'; }
  ];
  for (const change of changes) {
    const value = structuredClone(manifest); change(value);
    assert.throws(() => validateManifest(value), /Hub contract/);
  }
  for (const entrypoint of ['server.js', 'dist/../server.js', '/dist/server.js', 'dist//server.js',
    'dist/./server.js', 'dist/server.ts', 'dist\\server.js', 'dist/C:/server.js', 'dist/serve\u0085r.js']) {
    const value = structuredClone(manifest); value.launch.entrypoint = entrypoint;
    assert.throws(() => validateManifest(value), /entrypoint/);
  }
});

test('manifest validates environment prefix and UTF-8 byte limits', () => {
  for (const key of ['NODE_OPTIONS', 'TRANSPORT_TYPE', 'OSVDEV_lower', 'OSVDEV_Ü', 'OSVDEV_' + 'X'.repeat(122)]) {
    const value = structuredClone(manifest); value.launch.env = { [key]: 'x' };
    assert.throws(() => validateManifest(value), /key/);
  }
  for (const entry of ['x\0y', 'é'.repeat(8193), 20000]) {
    const value = structuredClone(manifest); value.launch.env = { OSVDEV_TIMEOUT_MS: entry };
    assert.throws(() => validateManifest(value), /value/);
  }
  const boundary = structuredClone(manifest);
  boundary.launch.env = { OSVDEV_TEST: 'é'.repeat(8192) };
  assert.doesNotThrow(() => validateManifest(boundary));
});

test('optional manifest defaults and exact pnpm versions follow schema 1', () => {
  const value = structuredClone(manifest);
  delete value.launch.args; delete value.launch.env;
  assert.doesNotThrow(() => validateManifest(value));
  value.install.packageManager = 'pnpm';
  for (const version of [undefined, '12', '^12.1.0', '12.1.0-beta.1', '12.1.0 --eval x']) {
    value.install.packageManagerVersion = version;
    assert.throws(() => validateManifest(value), /pnpm|packageManagerVersion/);
  }
  value.install.packageManagerVersion = '12.1.0';
  assert.doesNotThrow(() => validateManifest(value));
});

test('setup profiles describe keyless automatic, HTTP and existing helper modes', () => {
  assert.equal(validateSetup(setup), setup);
  assert.deepEqual(setup.profiles.map((profile: any) => profile.id), ['automatic', 'http', 'existing-helper']);
  assert.equal(setup.fields.every((field: any) => !field.secret), true);
  for (const id of ['automatic', 'http']) {
    const profile = setup.profiles.find((profile: any) => profile.id === id);
    assert.equal(validateProfile(setup, id, { ...profile.values }), true);
  }
  const existing = setup.profiles.find((profile: any) => profile.id === 'existing-helper');
  assert.throws(() => validateProfile(setup, existing.id, { ...existing.values }), /required/);
  assert.equal(validateProfile(setup, existing.id, { ...existing.values, OSVDEV_SOLVER_URL: 'http://127.0.0.1:8191/v1' }), true);
  assert.throws(() => validateProfile(setup, 'automatic', { OSVDEV_TRANSPORT: 'http', OSVDEV_SOLVER_AUTO_START: 'true' }), /mode/);
  assert.throws(() => validateProfile(setup, 'http', { OSVDEV_TRANSPORT: 'http', OSVDEV_SOLVER_AUTO_START: 'false', OSVDEV_SOLVER_URL: 'http://localhost:8191/v1' }), /cleared/);
  assert.throws(() => validateProfile(setup, 'missing', {}), /unknown/);
});

test('setup rejects unknown nested fields, duplicate identities and invalid references', () => {
  const changes: ((value: any) => void)[] = [
    value => { value.extra = true; },
    value => { value.fields[0].extra = true; },
    value => { value.fields[0].options[0].extra = true; },
    value => { value.profiles[0].extra = true; },
    value => { value.schemaVersion = 2; },
    value => { value.profiles = []; },
    value => { value.fields.push(structuredClone(value.fields[0])); },
    value => { value.profiles.push(structuredClone(value.profiles[0])); },
    value => { value.profiles[0].id = 'Not-Supported'; },
    value => { value.fields[0].options.push(structuredClone(value.fields[0].options[0])); },
    value => { value.fields[0].key = 'NODE_OPTIONS'; },
    value => { value.fields[0].secret = true; },
    value => { value.profiles[0].fields = ['OSVDEV_UNDECLARED']; },
    value => { value.profiles[0].fields.push(value.profiles[0].fields[0]); },
    value => { value.profiles[0].required = ['OSVDEV_SOLVER_URL']; },
    value => { value.profiles[0].clear = ['OSVDEV_TRANSPORT']; },
    value => { value.profiles[0].clear = [value.profiles[0].fields[0]]; },
    value => { value.profiles[0].values.OSVDEV_TRANSPORT = 'unknown'; },
    value => { value.title = 'é'.repeat(61); },
    value => { value.fields[0].label = 'newline\n'; },
    value => { value.fields[0].placeholder = '\u0085'; },
    value => { value.profiles[0].values.OSVDEV_TIMEOUT_MS = 'é'.repeat(501); }
  ];
  for (const change of changes) {
    const value = structuredClone(setup); change(value);
    assert.throws(() => validateSetup(value), /Hub contract/);
  }
});

test('setup prevents credential-like public defaults even on nonsecret fields', () => {
  const value = structuredClone(setup);
  value.fields.push({ key: 'OSVDEV_API_KEY', label: 'Key', description: 'Optional key.', secret: false, placeholder: '' });
  value.profiles[0].values.OSVDEV_API_KEY = 'synthetic';
  assert.throws(() => validateSetup(value), /credentials/);
  delete value.profiles[0].values.OSVDEV_API_KEY;
  value.fields[value.fields.length - 1].secret = true;
  value.profiles[0].values.OSVDEV_API_KEY = 'synthetic';
  assert.throws(() => validateSetup(value), /credentials/);
});

test('bounded JSON rejects invalid JSON and oversized files', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'osvdev-hub-json-'));
  try {
    const filename = path.join(directory, 'test.json');
    await writeFile(filename, '{"valid":true}');
    assert.deepEqual(await readBoundedJson(filename, 14), { valid: true });
    await assert.rejects(readBoundedJson(filename, 13), /size limit/);
    await writeFile(filename, '{"invalid":}');
    await assert.rejects(readBoundedJson(filename, 100), /invalid JSON/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('repository authoring checks detect lock drift and missing built entrypoints', async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'osvdev-hub-contract-'));
  const pkg = { name: 'osvdev-mcp', version: '1.0.0', scripts: { build: 'tsc' }, dependencies: { example: '1.0.0' } };
  const lock = { name: pkg.name, version: pkg.version, lockfileVersion: 3,
    packages: { '': { name: pkg.name, version: pkg.version, dependencies: pkg.dependencies } } };
  try {
    for (const [name, value] of Object.entries({ 'xim3k-hub.json': manifest, 'xim3k-hub.setup.json': setup, 'package.json': pkg, 'package-lock.json': lock })) {
      await writeFile(path.join(directory, name), JSON.stringify(value));
    }
    await writeFile(path.join(directory, 'HUB-COMPATIBILITY.md'), '# Source compatibility');
    const result = await validateRepository(directory);
    assert.equal(result.catalogAdmissionVerified, false);
    await assert.rejects(validateRepository(directory, { built: true }), /ENOENT|entrypoint/);
    await mkdir(path.join(directory, 'dist'));
    await writeFile(path.join(directory, 'dist/server.js'), '');
    assert.equal((await validateRepository(directory, { built: true })).builtEntrypointChecked, true);
    lock.packages[''].dependencies = { example: '2.0.0' };
    await writeFile(path.join(directory, 'package-lock.json'), JSON.stringify(lock));
    await assert.rejects(validateRepository(directory), /dependencies/);
    lock.version = '2.0.0';
    await writeFile(path.join(directory, 'package-lock.json'), JSON.stringify(lock));
    await assert.rejects(validateRepository(directory), /version/);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
