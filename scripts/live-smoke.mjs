#!/usr/bin/env node
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const root = fileURLToPath(new URL('../', import.meta.url));
const repetitions = Number(process.env.OSVDEV_LIVE_REPETITIONS ?? '2');
assert.ok(Number.isInteger(repetitions) && repetitions >= 1 && repetitions <= 5);
const cwd = await mkdtemp(path.join(os.tmpdir(), 'osvdev-live-'));
const env = Object.fromEntries(Object.entries(process.env).filter(([key, value]) => value !== undefined && !key.startsWith('OSVDEV_')));
Object.assign(env, { OSVDEV_TRANSPORT: 'http', OSVDEV_CACHE_TTL_MS: '60000', OSVDEV_REQUEST_INTERVAL_MS: '250' });
const transport = new StdioClientTransport({ command: process.execPath, args: [path.join(root, 'dist/server.js')], cwd, env, stderr: 'pipe' });
const client = new Client({ name: 'osvdev-live-smoke', version: '1' });
const report = { generatedAt: new Date().toISOString(), runtime: process.version, platform: process.platform, repetitions,
  mode: 'direct HTTP through real MCP stdio', checks: [], cloudflareChallengeObserved: false,
  limitations: ['No live Cloudflare challenge was observed; successful reads do not demonstrate universal challenge solving.', 'No hub catalog admission/install was performed.'] };
let stderr = '';
let stage = 'connect';
const call = async (name, args = {}, allowError = false) => {
  stage = name;
  const value = await client.callTool({ name, arguments: args }, undefined, { timeout: 180_000 });
  assert.equal(Boolean(value.isError), allowError, name + ': ' + JSON.stringify(value.structuredContent ?? value.content).slice(0, 600));
  const result = value.structuredContent ?? JSON.parse(value.content[0].text);
  report.checks.push({ tool: name, ok: true, source: result.source?.url ?? result.sources?.map(item => item.url) ?? null,
    snapshotId: result.source?.snapshotId ?? null, fetchedAt: result.source?.fetchedAt ?? null });
  return result;
};
try {
  await client.connect(transport);
  transport.stderr?.on('data', chunk => { stderr += chunk.toString(); });
  const listed = await client.listTools(); assert.equal(listed.tools.length, 23);
  for (let round = 0; round < repetitions; round++) {
    const status = await call('osv_status'); assert.ok(status.available && status.sample.id);
    const search = await call('search_vulnerabilities', { query: 'log4j', maxItems: 1, fresh: true });
    assert.equal(search.coverage.totalItems, 16); assert.equal(search.items.length, 1);
    const local = await call('search_vulnerabilities', { query: 'log4j', itemOffset: 1, maxItems: 16, snapshotId: search.source.snapshotId });
    assert.equal(local.items.length, 15); assert.notEqual(local.items[0].id, search.items[0].id);
    assert.ok(local.pagination.nextAfter);
    const page2 = await call('search_vulnerabilities', { query: 'log4j', after: local.pagination.nextAfter, fresh: true });
    const firstIds = new Set([...search.items, ...local.items].map(item => item.id));
    assert.ok(page2.items.length > 0 && page2.items.every(item => !firstIds.has(item.id)));
    const empty = await call('search_vulnerabilities', { query: 'OSVDEV-MCP-NO-SUCH-PACKAGE-9e032d490680', fresh: true }); assert.deepEqual(empty.items, []);
    const suggestions = await call('suggest_queries', { query: 'log4j', fresh: true }); assert.ok(Array.isArray(suggestions.suggestions));
    const ecosystems = await call('list_ecosystems', { fresh: true }); assert.ok(ecosystems.items.some(item => item.name === 'npm'));
    const id = 'GHSA-jfh8-c2jp-5v3q';
    const html = await call('get_vulnerability', { id, maxContentChars: 500, fresh: true });
    assert.equal(html.id, id); assert.ok(html.aliases.includes('CVE-2021-44228')); assert.ok(html.contentCoverage.nextOffset);
    const continuation = await call('get_vulnerability', { id, contentOffset: html.contentCoverage.nextOffset, maxContentChars: 500, snapshotId: html.source.snapshotId });
    assert.equal(continuation.contentCoverage.offset, html.contentCoverage.nextOffset);
    const recordResult = await call('get_record', { id, maxContentChars: 32000, fresh: true }); assert.equal(recordResult.coverage.nextOffset, null);
    const record = JSON.parse(recordResult.json); assert.equal(record.id, id); assert.ok(record.affected.length >= 1);
    const affectedResult = await call('get_affected', { id, affectedIndex: 0, maxContentChars: 32000 });
    assert.deepEqual(JSON.parse(affectedResult.json), record.affected[0]);
    const references = await call('get_references', { id }); assert.ok(references.items.some(item => item.type === 'ADVISORY'));
    const relations = await call('get_relations', { id, relation: 'aliases' }); assert.ok(relations.items.some(item => item.id === 'CVE-2021-44228'));
    const fixes = await call('get_fixes', { id, packageName: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven' }); assert.ok(fixes.items.some(item => item.kind === 'fixed'));
    const query = { name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven', version: '2.14.1', fresh: true };
    const matched = await call('query_package', query); assert.ok(matched.items.some(item => item.id === id));
    const purl = await call('query_package', { purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', fresh: true });
    assert.deepEqual(purl.items.map(item => item.id).sort(), matched.items.map(item => item.id).sort());
    const commit = '6879efc2c1596d11a6a6ad296f80063b558d5e0f';
    const commitResult = await call('query_commit', { commit, fresh: true }); assert.ok(commitResult.items.some(item => item.id === 'OSV-2020-484'));
    const batch = await call('query_batch', { queries: [{ name: query.name, ecosystem: query.ecosystem, version: query.version }, { commit }], fresh: true });
    assert.ok(batch.items[0].matches.some(item => item.id === id)); assert.ok(batch.items[1].matches.some(item => item.id === 'OSV-2020-484'));
    const comparison = await call('compare_versions', { name: 'jinja2', ecosystem: 'PyPI', versions: ['2.4.1', '3.1.6'], fresh: true });
    assert.ok(comparison.items[0].matches.length > 0); assert.equal(comparison.items.length, 2);
    const read = await call('read_vulnerabilities', { ids: [id, 'OSV-2020-584'], maxContentChars: 500, fresh: true }); assert.ok(read.items.every(item => item.id && !item.error));
    const blog = await call('list_blog', { maxItems: 2, fresh: true }); assert.ok(blog.items.length === 2);
    const article = await call('read_blog_post', { url: blog.items[0].url, maxContentChars: 500, fresh: true }); assert.ok(article.title && article.body);
    const docs = await call('search_documentation', { query: 'pagination', fresh: true }); assert.ok(docs.items.length > 0);
    const documentation = await call('read_documentation', { topic: 'query', maxContentChars: 1000, fresh: true }); assert.ok(documentation.title && documentation.body);
    const schema = await call('read_documentation', { topic: 'schema', maxContentChars: 500, fresh: true }); assert.match(schema.title, /Vulnerability/i);
    const missing = await call('get_vulnerability', { id: 'OSVDEV-MISSING-9e032d490680', fresh: true }, true); assert.equal(missing.error.code, 'NOT_FOUND');
    const missingJson = await call('get_record', { id: 'OSVDEV-MISSING-9e032d490680', fresh: true }, true); assert.equal(missingJson.error.code, 'NOT_FOUND');
    const withdrawn = await call('get_vulnerability', { id: 'GHSA-mxmg-3p7m-2ghr', maxContentChars: 200, fresh: true });
    assert.ok(withdrawn.withdrawn && !withdrawn.error);
    const withdrawnJson = await call('get_record', { id: 'GHSA-mxmg-3p7m-2ghr', maxContentChars: 32000, fresh: true });
    assert.equal(JSON.parse(withdrawnJson.json).withdrawn, withdrawn.withdrawn);
    const statusLocal = await call('source_status'); assert.equal(statusLocal.helperRequests, 0);
    await call('research_guide');
    console.log(JSON.stringify({ round: round + 1, ok: true, calls: report.checks.length, log4jMatches: matched.items.length, nativeSecondPage: page2.items.length }));
  }
  await call('clear_cache');
  assert.equal(stderr, '');
  report.ok = true;
  const outputIndex = process.argv.indexOf('--output');
  if (outputIndex !== -1) { assert.ok(process.argv[outputIndex + 1]); await writeFile(process.argv[outputIndex + 1], JSON.stringify(report, null, 2) + '\n'); }
  console.log(JSON.stringify({ ok: true, repetitions, tools: listed.tools.length, calls: report.checks.length, generatedAt: report.generatedAt }));
} catch (error) {
  console.error(JSON.stringify({ ok: false, stage, message: error.message })); process.exitCode = 1;
} finally { await client.close(); await transport.close(); await rm(cwd, { recursive: true, force: true }); }
