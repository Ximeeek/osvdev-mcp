#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { access, lstat, mkdir, mkdtemp, readFile, readdir, realpath, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const options = new Map();
for (let i = 2; i < process.argv.length; i += 2) {
  assert.ok(['--node', '--npm-cli', '--output'].includes(process.argv[i]) && process.argv[i + 1], 'Use --node <executable>, --npm-cli <npm-cli.js>, or --output <report.json>.');
  options.set(process.argv[i], process.argv[i + 1]);
}
const node = options.has('--node') ? path.resolve(options.get('--node')) : process.execPath;
const npmCandidates = [options.get('--npm-cli'), process.env.npm_execpath,
  path.join(path.dirname(node), 'node_modules/npm/bin/npm-cli.js'),
  path.resolve(path.dirname(node), '../lib/node_modules/npm/bin/npm-cli.js'),
  path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js'),
  path.resolve(path.dirname(process.execPath), '../lib/node_modules/npm/bin/npm-cli.js')].filter(Boolean);
let npmCli;
for (const candidate of npmCandidates) { try { await access(candidate); npmCli = candidate; break; } catch {} }
assert.ok(npmCli, 'Pass --npm-cli with an installed npm-cli.js.');
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(?:GITHUBADVISORIES_|OSVDEV_|NVD_|NODE_OPTIONS$|NODE_ENV$|npm_config_(?:ignore_scripts|omit|production)$)/i.test(key)));
const pathKey = Object.keys(env).find(key => key.toLowerCase() === 'path') ?? 'PATH';
env[pathKey] = path.dirname(node) + path.delimiter + (env[pathKey] ?? '');

function command(executable, args, cwd = root, timeout = 180_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, { cwd, env, windowsHide: true, detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    let expired = false;
    const append = chunk => { output = (output + chunk.toString()).slice(-20_000); };
    child.stdout.on('data', append); child.stderr.on('data', append);
    const timer = setTimeout(() => {
      expired = true;
      if (process.platform === 'win32' && child.pid) {
        const killer = spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
        killer.once('error', () => child.kill());
      } else if (child.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); } }
      else child.kill();
    }, timeout);
    child.once('error', error => { clearTimeout(timer); reject(error); });
    child.once('close', code => {
      clearTimeout(timer);
      if (expired || code !== 0) reject(new Error((expired ? 'Command deadline exceeded' : 'Command failed (' + code + ')') + ': ' + executable + ' ' + args.join(' ') + '\n' + output));
      else resolve(output);
    });
  });
}
async function absent(filename) {
  try { await access(filename); return false; } catch (error) { if (error.code === 'ENOENT') return true; throw error; }
}
async function expandedBytes(directory) {
  let total = 0;
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const filename = path.join(directory, entry.name);
    const info = await lstat(filename);
    assert.ok(!info.isSymbolicLink(), 'Source archive must not contain symbolic links.');
    if (info.isDirectory()) total += await expandedBytes(filename);
    else { assert.ok(info.isFile(), 'Unsupported source archive entry.'); total += info.size; }
  }
  return total;
}

const sha = (await command('git', ['rev-parse', 'HEAD'])).trim();
const packageName = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8')).name;
const report = { generatedAt: new Date().toISOString(), package: packageName, testedCommit: sha, ok: false,
  environment: { node: (await command(node, ['--version'])).trim(), npm: (await command(node, [npmCli, '--version'])).trim(), platform: process.platform, arch: process.arch },
  source: { immutableGitArchive: true, trackedFilesOnly: true, compressedLimitBytes: 64 * 1024 * 1024, expandedLimitBytes: 256 * 1024 * 1024 }, checks: [],
  scope: 'Finite clean-source acceptance on the recorded OS/runtime. No hub install, catalog admission, live source availability or exhaustive correctness claim.' };
const temporaryBase = await realpath(os.tmpdir());
const temporary = await mkdtemp(path.join(temporaryBase, 'mcp-clean-source-'));
const temporaryResolved = await realpath(temporary);
assert.equal(path.dirname(temporaryResolved), temporaryBase, 'Temporary directory must remain a direct OS temp child.');
assert.ok(path.basename(temporaryResolved).startsWith('mcp-clean-source-'));
try {
  const entries = (await command('git', ['ls-tree', '-r', '--name-only', sha])).trim().split(/\r?\n/);
  assert.ok(entries.every(name => !name.startsWith('/') && !name.includes('\\') && !name.split('/').includes('..')), 'Unsafe source archive path.');
  assert.ok(entries.every(name => !/^(?:\.git|node_modules|dist|\.osvdev-mcp|\.githubadvisories-mcp|\.nvd-mcp)(?:\/|$)/.test(name)), 'Generated dependencies, build or state must not be tracked.');
  const modes = await command('git', ['ls-tree', '-r', sha]);
  assert.doesNotMatch(modes, /^(?:120000|160000) /m, 'Source archives cannot rely on symlinks or submodules.');
  const archive = path.join(temporary, 'source.tar');
  const zip = path.join(temporary, 'source.zip');
  const checkout = path.join(temporary, 'source');
  await mkdir(checkout);
  await command('git', ['archive', '--format=tar', '--output=' + archive, sha]);
  await command('git', ['archive', '--format=zip', '--output=' + zip, sha]);
  report.source.compressedBytes = (await stat(zip)).size;
  report.source.archiveSha256 = createHash('sha256').update(await readFile(zip)).digest('hex');
  assert.ok(report.source.compressedBytes < report.source.compressedLimitBytes, 'Source archive exceeds the hub compressed limit.');
  await command('tar', ['-xf', archive, '-C', checkout]);
  report.source.expandedBytes = await expandedBytes(checkout);
  assert.ok(report.source.expandedBytes < report.source.expandedLimitBytes, 'Source archive exceeds the hub expanded limit.');
  for (const generated of ['.git', 'node_modules', 'dist']) assert.ok(await absent(path.join(checkout, generated)), 'Dirty source archive contains ' + generated);
  report.checks.push({ name: 'immutable-source-archive', ok: true });
  const pkg = JSON.parse(await readFile(path.join(checkout, 'package.json'), 'utf8'));
  const lockBefore = await readFile(path.join(checkout, 'package-lock.json'));
  const commands = [['ci', '--include=dev', '--no-audit', '--no-fund'], ['run', pkg.scripts.check ? 'check' : 'typecheck'], ['run', 'build'], ['test']];
  if (pkg.scripts['check:hub']) commands.push(['run', 'check:hub']);
  if (pkg.scripts['test:health']) commands.push(['run', 'test:health']);
  else if (pkg.scripts['test:hub']) commands.push(['run', 'test:hub']);
  for (const args of commands) {
    process.stdout.write(JSON.stringify({ check: 'npm ' + args.join(' '), runtime: report.environment.node, testedCommit: sha }) + '\n');
    const started = Date.now();
    const output = await command(node, [npmCli, ...args], checkout, 300_000);
    const testCount = /(?:tests\s+|# tests\s+)(\d+)/.exec(output)?.[1];
    report.checks.push({ name: 'npm ' + args.join(' '), ok: true, elapsedMs: Date.now() - started, ...(testCount ? { tests: Number(testCount) } : {}) });
  }
  assert.deepEqual(await readFile(path.join(checkout, 'package-lock.json')), lockBefore, 'Frozen dependency install changed package-lock.json.');
  report.ok = true;
} catch (error) {
  report.error = error.message;
  process.exitCode = 1;
} finally {
  // Validate the actual target again before recursive cleanup; never clean a
  // repository, package cache, or a computed parent directory.
  assert.equal(await realpath(temporary), temporaryResolved);
  assert.equal(path.dirname(temporaryResolved), temporaryBase);
  assert.ok(path.basename(temporaryResolved).startsWith('mcp-clean-source-'));
  await rm(temporaryResolved, { recursive: true, force: true });
  const output = path.resolve(root, options.get('--output') ?? 'docs/audit-clean-source.json');
  await mkdir(path.dirname(output), { recursive: true });
  await writeFile(output, JSON.stringify(report, null, 2) + '\n');
  process.stdout.write(JSON.stringify({ ok: report.ok, testedCommit: sha, runtime: report.environment.node, report: output, ...(report.error ? { error: report.error } : {}) }) + '\n');
}
