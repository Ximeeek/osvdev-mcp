#!/usr/bin/env node
import assert from 'node:assert/strict';
import { constants, createReadStream } from 'node:fs';
import { copyFile, mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// Explicit live opt-in. Build first. --archive <path> reuses only verified,
// read-only release bytes; without it, the real installer downloads the pin.
const run = promisify(execFile);
const repo = fileURLToPath(new URL('../', import.meta.url));
const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
const osv = pkg.name === 'osvdev-mcp';
const prefix = osv ? 'OSVDEV_' : 'GITHUBADVISORIES_';
const expectedHash = '309ABD7C821546325AE6C509B40D969C5E39034BE2314D21B3F5E0517FEDA7A7';
const argument = name => { const i = process.argv.indexOf(name); if (i < 0) return undefined; assert.ok(process.argv[i + 1], `Missing ${name} value`); return process.argv[i + 1]; };
const archive = argument('--archive');
const archiveOut = argument('--archive-out');
const archiveOrigin = argument('--archive-origin') ?? 'Caller-supplied archive; verified SHA-256, prior download conditions unknown.';
const output = path.resolve(argument('--output') ?? path.join(repo, 'docs/audit-helper-live.json'));
const root = await mkdtemp(path.join(tmpdir(), `${osv ? 'osv' : 'github'}-helper-audit-`));
const install = path.join(root, 'html-solver', 'v3.5.2');
const executable = path.join(install, 'flaresolverr', 'flaresolverr.exe');
const marker = path.join(install, 'installed.json');
const report = { schemaVersion: 1, package: pkg.name, packageVersion: pkg.version, startedAt: new Date().toISOString(),
  node: process.version, platform: process.platform, architecture: process.arch, checks: [], passed: false,
  isolation: { temporaryDataDirectory: true, dynamicallyAllocatedLoopbackPort: true, personalProfilesUsed: false, sharedHelperModified: false },
  archive: { version: '3.5.2', sha256: expectedHash, mode: archive ? 'reused_verified_release_archive' : 'fresh_official_download',
    origin: archive ? archiveOrigin : 'https://github.com/FlareSolverr/FlareSolverr/releases/download/v3.5.2/flaresolverr_windows_x64.zip' },
  limits: ['A real source challenge was not observed; successful public rendered reads do not certify future challenge solving.',
    'Cold means a fresh runtime extraction into empty storage; archive-download reuse is reported separately.',
    'Windows x64 live run only; mocked fault tests cover separate installer failure schedules.'] };
let client, stdio, stderr = '', port;
const hashFile = async file => { const hash = createHash('sha256'); for await (const data of createReadStream(file)) hash.update(data); return hash.digest('hex').toUpperCase(); };
const check = (name, details = {}) => report.checks.push({ check: name, passed: true, ...details });
const choosePort = () => new Promise((resolve, reject) => {
  const listener = createServer(); listener.once('error', reject);
  listener.listen(0, '127.0.0.1', () => { const selected = listener.address().port; listener.close(error => error ? reject(error) : resolve(selected)); });
});
const reachable = async () => {
  try { const response = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(1000), redirect: 'error' });
    void response.body?.cancel().catch(() => {}); return true; } catch { return false; }
};
const close = async () => {
  await client?.close(); client = undefined; stdio = undefined;
  if (port) {
    const deadline = Date.now() + 12000;
    while (await reachable()) { if (Date.now() >= deadline) throw new Error('Owned helper remained reachable after MCP shutdown.'); await delay(150); }
  }
};
async function connect() {
  port = await choosePort();
  const env = Object.fromEntries(Object.entries(process.env).filter(([key, value]) => value !== undefined && !key.startsWith(prefix)));
  Object.assign(env, { [`${prefix}DATA_DIR`]: root, [`${prefix}TRANSPORT`]: 'solver', [`${prefix}SOLVER_AUTO_START`]: 'true',
    [`${prefix}SOLVER_URL`]: `http://127.0.0.1:${port}/v1`, [`${prefix}OPERATION_TIMEOUT_MS`]: '300000' });
  if (!osv) Object.assign(env, { GITHUBADVISORIES_SOLVER_START_TIMEOUT_MS: '180000', GITHUBADVISORIES_SOLVER_TIMEOUT_MS: '120000' });
  stderr = '';
  stdio = new StdioClientTransport({ command: process.execPath, args: [path.join(repo, 'dist', 'server.js')], cwd: root, env, stderr: 'pipe' });
  stdio.stderr?.on('data', data => { stderr += data; });
  client = new Client({ name: 'isolated-helper-audit', version: '1' });
  await client.connect(stdio);
  const tools = await client.listTools();
  assert.equal(tools.tools.length, osv ? 23 : 16);
}
async function call(name, args = {}) {
  const started = Date.now();
  const result = await client.callTool({ name, arguments: args }, undefined, { timeout: 300000 });
  assert.ok(!result.isError, `${name}: ${JSON.stringify(result.structuredContent)}`);
  assert.ok(result.structuredContent);
  return { data: result.structuredContent, elapsedMs: Date.now() - started };
}
async function readExact(label) {
  const result = await call(osv ? 'get_vulnerability' : 'get_advisory', { [osv ? 'id' : 'advisory']: 'GHSA-jfh8-c2jp-5v3q', maxContentChars: 1000, fresh: true });
  assert.equal(result.data[osv ? 'id' : 'ghsaId'], 'GHSA-jfh8-c2jp-5v3q');
  if (osv) assert.ok(result.data.aliases.includes('CVE-2021-44228')); else assert.equal(result.data.cveId, 'CVE-2021-44228');
  assert.equal(result.data.source.transport, 'solver_html'); assert.equal(result.data.source.httpStatus, null);
  check(label, { elapsedMs: result.elapsedMs, exactId: 'GHSA-jfh8-c2jp-5v3q', cveAlias: 'CVE-2021-44228', source: result.data.source });
}
try {
  assert.equal(process.platform, 'win32', 'The cold installer run targets Windows.');
  if (archive) {
    assert.equal(await hashFile(archive), expectedHash);
    report.archive.bytes = (await stat(archive)).size;
  }
  const started = Date.now();
  const args = ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', path.join(repo, 'scripts/start-html-solver.ps1'), '-PrepareOnly', '-InstallDirectory', install];
  if (archive) args.push('-ArchivePath', path.resolve(archive));
  const installed = await run('powershell.exe', args, { windowsHide: true, timeout: 180000, maxBuffer: 16384 });
  const metadata = JSON.parse(installed.stdout.trim());
  assert.equal(metadata.version, '3.5.2'); assert.equal(metadata.verifiedArchiveSha256, expectedHash);
  assert.equal(path.resolve(metadata.executable), executable); assert.ok((await stat(executable)).size > 0);
  if (!archive) {
    const downloaded = path.join(install, 'flaresolverr-v3.5.2-windows.zip');
    assert.equal(await hashFile(downloaded), expectedHash);
    report.archive.bytes = (await stat(downloaded)).size;
    if (archiveOut) { await copyFile(downloaded, path.resolve(archiveOut), constants.COPYFILE_EXCL); report.archive.exportedForReadOnlyReuse = true; }
  }
  const coldMarkerHash = await hashFile(marker), coldExecutableHash = await hashFile(executable);
  report.compiledModules = {};
  for (const name of ['server.js', 'transport.js', osv ? 'solver-manager.js' : 'solver.js', 'config.js']) {
    report.compiledModules[name] = await hashFile(path.join(repo, 'dist', name));
  }
  report.harnessSha256 = await hashFile(fileURLToPath(import.meta.url));
  check('cold_real_pinned_extraction', { elapsedMs: Date.now() - started, markerSha256: coldMarkerHash, executableSha256: coldExecutableHash,
    archiveMode: report.archive.mode, startupDuringPrepareOnly: false });
  await connect();
  const prepared = await call('prepare_access');
  assert.equal(prepared.data.ready, true); assert.equal(prepared.data.reused, false); assert.equal(prepared.data.ownedProcess, true);
  check('real_stdio_prepare_access_owned_start', { elapsedMs: prepared.elapsedMs, ready: true, reused: false, ownedProcess: true });
  const warm = await call('prepare_access');
  assert.equal(warm.data.ready, true); assert.equal(warm.data.reused, true); assert.equal(warm.data.ownedProcess, true);
  check('real_stdio_prepare_access_warm_reuse', { elapsedMs: warm.elapsedMs, ready: true, reused: true, ownedProcess: true });
  await readExact('rendered_exact_advisory');
  const listing = await call(osv ? 'search_vulnerabilities' : 'list_advisories', { ...(osv ? { query: 'log4j' } : {}), maxItems: 3, fresh: true });
  assert.ok(listing.data.items.length > 0); assert.equal(listing.data.source.transport, 'solver_html'); assert.equal(listing.data.source.httpStatus, null);
  check('rendered_native_listing', { elapsedMs: listing.elapsedMs, returned: listing.data.items.length, source: listing.data.source });
  assert.equal(stderr, ''); await close(); check('first_owned_helper_cleanup', { endpointClosed: true });
  await connect();
  const restarted = await call('prepare_access');
  assert.equal(restarted.data.ready, true); assert.equal(restarted.data.reused, false); assert.equal(restarted.data.ownedProcess, true);
  assert.equal(await hashFile(marker), coldMarkerHash); assert.equal(await hashFile(executable), coldExecutableHash);
  check('warm_install_restart_without_reextraction', { elapsedMs: restarted.elapsedMs, ready: true, ownedProcess: true, markerUnchanged: true, executableUnchanged: true });
  await readExact('rendered_exact_advisory_after_restart');
  assert.equal(stderr, ''); await close(); check('second_owned_helper_cleanup', { endpointClosed: true });
  report.passed = true;
} catch (error) {
  report.checks.push({ check: 'failure', passed: false, code: error?.code ?? 'ASSERTION_OR_RUNTIME_FAILURE', message: String(error?.message ?? error).replaceAll(root, '<isolated-data-dir>') });
  process.exitCode = 1;
} finally {
  try { await close(); check('final_endpoint_cleanup', { endpointClosed: true }); } catch (error) { report.passed = false; report.checks.push({ check: 'cleanup', passed: false, message: error.message }); process.exitCode = 1; }
  // This is the exact directory created by mkdtemp above, never a supplied path.
  try {
    assert.ok(path.resolve(root).startsWith(path.resolve(tmpdir()) + path.sep));
    assert.ok(path.basename(root).startsWith(osv ? 'osv-helper-audit-' : 'github-helper-audit-'));
    await rm(root, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }); check('temporary_data_removed');
  }
  catch { report.passed = false; report.checks.push({ check: 'temporary_data_removed', passed: false }); process.exitCode = 1; }
  report.finishedAt = new Date().toISOString();
  await writeFile(output, JSON.stringify(report, null, 2) + '\n');
  console.log(JSON.stringify({ passed: report.passed, checks: report.checks.length, output }));
}
