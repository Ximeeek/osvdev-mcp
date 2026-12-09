#!/usr/bin/env node
/** Independent schema-1 checks derived from xim3k-hub 0.6.3 catalog.rs/setup.rs.
 * This validates source compatibility; it cannot admit an unlisted source.
 */
import assert from 'node:assert/strict';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const controls = /[\u0000-\u001f\u007f-\u009f]/u;
const byteLength = value => Buffer.byteLength(value, 'utf8');
const has = (value, key) => Object.hasOwn(value, key);
const fail = message => { throw new Error(`Hub contract: ${message}`); };
const check = (condition, message) => { if (!condition) fail(message); };

function object(value, label) {
  check(value !== null && typeof value === 'object' && !Array.isArray(value), `${label} must be an object.`);
}

function shape(value, required, optional, label) {
  object(value, label);
  for (const key of required) check(has(value, key), `${label}.${key} is required.`);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) check(allowed.has(key), `${label} has unsupported field ${key}.`);
}

function string(value, label) { check(typeof value === 'string', `${label} must be a string.`); }
function text(value, max, label, empty = false) {
  string(value, label);
  check((empty || value.trim().length > 0) && byteLength(value) <= max && !controls.test(value), `${label} has invalid text or length.`);
}
function array(value, max, label) {
  check(Array.isArray(value) && value.length <= max, `${label} must be an array of at most ${max} items.`);
}
function unique(values, label) { check(new Set(values).size === values.length, `${label} contains duplicates.`); }
function allowedEnv(key, prefix) {
  return typeof key === 'string' && key.startsWith(prefix) && byteLength(key) <= 128 && /^[A-Z0-9_]+$/.test(key);
}

/** Mirrors the supported manifest constraints, using OSV.dev's stable identity. */
export function validateManifest(manifest, { id = 'osvdev', prefix = 'OSVDEV_' } = {}) {
  shape(manifest, ['schemaVersion', 'id', 'name', 'category', 'runtime', 'install', 'launch', 'health'], [], 'manifest');
  check(manifest.schemaVersion === 1, 'unsupported manifest schemaVersion.');
  check(manifest.id === id && manifest.category === 'hacking-mcp', 'manifest identity/category mismatch.');
  string(manifest.name, 'manifest.name');
  shape(manifest.runtime, ['kind', 'minimumMajor'], [], 'runtime');
  check(manifest.runtime.kind === 'node' && Number.isInteger(manifest.runtime.minimumMajor)
    && manifest.runtime.minimumMajor >= 22 && manifest.runtime.minimumMajor <= 100, 'unsupported runtime.');
  shape(manifest.install, ['packageManager', 'buildScript', 'frozenLockfile'], ['packageManagerVersion'], 'install');
  check(['npm', 'pnpm'].includes(manifest.install.packageManager)
    && manifest.install.buildScript === 'build' && manifest.install.frozenLockfile === true, 'unsupported installation contract.');
  if (has(manifest.install, 'packageManagerVersion') && manifest.install.packageManagerVersion !== null) {
    string(manifest.install.packageManagerVersion, 'install.packageManagerVersion');
  }
  if (manifest.install.packageManager === 'pnpm') {
    check(typeof manifest.install.packageManagerVersion === 'string'
      && /^[0-9]+\.[0-9]+\.[0-9]+$/.test(manifest.install.packageManagerVersion), 'pnpm requires an exact major.minor.patch version.');
  }
  shape(manifest.launch, ['entrypoint'], ['args', 'env'], 'launch');
  const entrypoint = manifest.launch.entrypoint;
  check(typeof entrypoint === 'string' && entrypoint.startsWith('dist/') && entrypoint.endsWith('.js')
    && !entrypoint.includes('\\') && !entrypoint.includes(':') && !controls.test(entrypoint)
    && entrypoint.split('/').every(part => part !== '' && part !== '.' && part !== '..'), 'unsafe dist/*.js entrypoint.');
  const args = has(manifest.launch, 'args') ? manifest.launch.args : [];
  array(args, 20, 'launch.args');
  for (const value of args) text(value, 1000, 'launch argument', true);
  const env = has(manifest.launch, 'env') ? manifest.launch.env : {};
  object(env, 'launch.env');
  for (const [key, value] of Object.entries(env)) {
    check(allowedEnv(key, prefix), 'launch.env has an unsupported key.');
    check(typeof value === 'string' && byteLength(value) <= 16384 && !value.includes('\0'), 'launch.env has an invalid value.');
  }
  shape(manifest.health, ['minimumTools'], [], 'health');
  check(Number.isInteger(manifest.health.minimumTools) && manifest.health.minimumTools >= 1
    && manifest.health.minimumTools <= 10000, 'invalid health.minimumTools.');
  return manifest;
}

/** Mirrors setup metadata including defaults for clear/required/options. */
export function validateSetup(setup, { prefix = 'OSVDEV_' } = {}) {
  shape(setup, ['schemaVersion', 'title', 'description', 'fields', 'profiles'], [], 'setup');
  check(setup.schemaVersion === 1, 'unsupported setup schemaVersion.');
  text(setup.title, 120, 'setup.title');
  text(setup.description, 2000, 'setup.description');
  array(setup.fields, 30, 'setup.fields');
  array(setup.profiles, 8, 'setup.profiles');
  check(setup.profiles.length > 0, 'setup.profiles must not be empty.');
  const fields = new Map();
  for (const field of setup.fields) {
    shape(field, ['key', 'label', 'description', 'secret', 'placeholder'], ['options'], 'setup field');
    check(allowedEnv(field.key, prefix) && !fields.has(field.key), 'setup field has an invalid or duplicate key.');
    text(field.label, 120, 'field.label'); text(field.description, 1000, 'field.description');
    check(typeof field.secret === 'boolean', 'field.secret must be boolean.');
    text(field.placeholder, 160, 'field.placeholder', true);
    const options = has(field, 'options') ? field.options : [];
    array(options, 20, 'field.options');
    check(!field.secret || options.length === 0, 'secret fields cannot expose options.');
    for (const option of options) {
      shape(option, ['value', 'label'], [], 'field option');
      text(option.value, 160, 'option.value'); text(option.label, 120, 'option.label');
    }
    unique(options.map(option => option.value), 'field.options');
    fields.set(field.key, field);
  }
  const ids = new Set();
  for (const profile of setup.profiles) {
    shape(profile, ['id', 'label', 'description', 'values', 'fields'], ['clear', 'required'], 'setup profile');
    text(profile.id, 64, 'profile.id');
    check(/^[a-z0-9-]+$/.test(profile.id) && !ids.has(profile.id), 'invalid or duplicate profile.id.');
    ids.add(profile.id);
    text(profile.label, 120, 'profile.label'); text(profile.description, 1000, 'profile.description');
    object(profile.values, 'profile.values');
    check(Object.keys(profile.values).length <= 30, 'profile.values exceeds 30 entries.');
    const clear = has(profile, 'clear') ? profile.clear : [];
    const required = has(profile, 'required') ? profile.required : [];
    array(profile.fields, 30, 'profile.fields'); array(clear, 30, 'profile.clear'); array(required, 30, 'profile.required');
    for (const key of [...profile.fields, ...clear, ...required, ...Object.keys(profile.values)]) {
      check(typeof key === 'string' && fields.has(key), 'profile references an undeclared field.');
    }
    unique(profile.fields, 'profile.fields');
    check(required.every(key => profile.fields.includes(key)), 'required fields must be editable in their profile.');
    check(clear.every(key => !profile.fields.includes(key) && !has(profile.values, key)), 'profile.clear overlaps values or fields.');
    for (const [key, value] of Object.entries(profile.values)) {
      const field = fields.get(key);
      check(!field.secret && !['TOKEN', 'SECRET', 'PASSWORD', 'API_KEY'].some(part => key.includes(part)), 'public profile values cannot contain credentials.');
      text(value, 1000, 'public profile value');
      check(!field.options?.length || field.options.some(option => option.value === value), 'public profile value is outside field options.');
    }
  }
  return setup;
}

/** Same required-value/mode checks as the hub's save-time validate_profile. */
export function validateProfile(setup, id, env) {
  object(env, 'profile environment');
  for (const value of Object.values(env)) string(value, 'profile environment value');
  const profile = setup.profiles.find(item => item.id === id);
  check(!!profile, 'unknown setup profile.');
  for (const key of profile.required ?? []) check(typeof env[key] === 'string' && env[key].trim() !== '', 'a required profile field is missing.');
  for (const [key, value] of Object.entries(profile.values)) check(env[key] === value, 'saved profile mode values do not match.');
  for (const key of profile.clear ?? []) check(!has(env, key) || env[key] === '', 'cleared profile fields contain saved values.');
  return true;
}

export async function readBoundedJson(filename, maxBytes) {
  const metadata = await stat(filename);
  check(metadata.isFile() && metadata.size <= maxBytes, 'JSON file is missing or exceeds its size limit.');
  const bytes = await readFile(filename);
  check(bytes.length <= maxBytes, 'JSON file exceeds its size limit.');
  try { return JSON.parse(bytes.toString('utf8')); }
  catch { fail('invalid JSON.'); }
}

/** Local authoring checks; no network, hub writes, installs or client changes. */
export async function validateRepository(root, { built = false } = {}) {
  const manifest = validateManifest(await readBoundedJson(path.join(root, 'xim3k-hub.json'), 128 * 1024));
  let setup;
  try { setup = validateSetup(await readBoundedJson(path.join(root, 'xim3k-hub.setup.json'), 64 * 1024)); }
  catch (error) { if (error?.code !== 'ENOENT') throw error; }
  const pkg = await readBoundedJson(path.join(root, 'package.json'), 1024 * 1024);
  check(typeof pkg.version === 'string' && pkg.version !== '' && byteLength(pkg.version) < 100, 'package version is missing or invalid.');
  check(typeof pkg.scripts?.build === 'string' && pkg.scripts.build.trim() !== '', 'package build script is missing.');
  if (manifest.install.packageManager === 'npm') {
    const lock = await readBoundedJson(path.join(root, 'package-lock.json'), 16 * 1024 * 1024);
    check(lock.version === pkg.version && lock.name === pkg.name, 'package-lock root name/version does not match package.json.');
    if (lock.packages?.['']) {
      check(lock.packages[''].version === pkg.version && lock.packages[''].name === pkg.name, 'package-lock package root does not match package.json.');
      for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        try { assert.deepEqual(lock.packages[''][key] ?? {}, pkg[key] ?? {}); }
        catch { fail(`package-lock root ${key} does not match package.json.`); }
      }
    }
  } else {
    check((await stat(path.join(root, 'pnpm-lock.yaml'))).isFile(), 'pnpm lockfile is missing.');
    check(pkg.packageManager === `pnpm@${manifest.install.packageManagerVersion}`, 'packageManager does not match pinned pnpm version.');
  }
  check((await stat(path.join(root, 'HUB-COMPATIBILITY.md'))).isFile(), 'HUB-COMPATIBILITY.md is missing.');
  if (built) check((await stat(path.join(root, manifest.launch.entrypoint))).isFile(), 'built entrypoint is missing.');
  return { valid: true, id: manifest.id, schemaVersion: manifest.schemaVersion, minimumTools: manifest.health.minimumTools,
    setupProfiles: setup?.profiles.map(profile => profile.id) ?? [], builtEntrypointChecked: built, catalogAdmissionVerified: false };
}

const invoked = process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (invoked) {
  try {
    const args = process.argv.slice(2);
    check(args.every(argument => argument === '--built'), 'only --built is supported.');
    const root = fileURLToPath(new URL('../', import.meta.url));
    console.log(JSON.stringify(await validateRepository(root, { built: args.includes('--built') }), null, 2));
  } catch (error) {
    console.error(error?.message || 'Hub compatibility validation failed.');
    process.exitCode = 1;
  }
}
