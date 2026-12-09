import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createServer } from '../src/server.js';
import { OsvClient } from '../src/service.js';
import { Transport } from '../src/transport.js';
import { readConfig } from '../src/config.js';
import { AppError } from '../src/errors.js';

const id = 'GHSA-example-1234-5678';
const fixture = (name: string) => readFileSync(new URL(`fixtures/${name}.html`, import.meta.url), 'utf8');
const record = { id, modified: '2025-03-05T06:07:08Z', summary: 'Controlled protocol fixture',
  references: [{ type: 'ADVISORY', url: 'https://example.invalid/advisory' }],
  affected: [{ package: { name: 'example', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.3' }] }] }],
};
const cases: Record<string, Record<string, unknown>> = {
  source_status: {}, osv_status: {}, search_vulnerabilities: { query: 'example' },
  suggest_queries: { query: 'example' }, list_ecosystems: {}, get_vulnerability: { id },
  get_record: { id }, read_vulnerabilities: { ids: [id] }, get_affected: { id },
  get_references: { id }, get_relations: { id }, get_fixes: { id },
  query_package: { name: 'example', ecosystem: 'npm', version: '1.0.0' },
  query_commit: { commit: 'a'.repeat(40) },
  query_batch: { queries: [{ name: 'example', ecosystem: 'npm', version: '1.0.0' }, { commit: 'b'.repeat(40) }] },
  compare_versions: { name: 'example', ecosystem: 'npm', versions: ['1.0.0', '2.0.0'] },
  list_blog: {}, read_blog_post: { url: 'https://osv.dev/blog/posts/example/' },
  search_documentation: { query: 'query' }, read_documentation: { topic: 'api' },
  research_guide: {}, prepare_access: {}, clear_cache: {},
};

test('audit replay drives all 23 tools through protocol and actual source adapters', async t => {
  const requests: { url: string; body: any }[] = [];
  let broken = false;
  const transport = new Transport(readConfig({ OSVDEV_TRANSPORT: 'http', OSVDEV_REQUEST_INTERVAL_MS: '0' }), async (input, options) => {
    assert.ok(options?.signal instanceof AbortSignal);
    assert.equal(options.signal.aborted, false);
    if (broken) throw new AppError('NETWORK_ERROR', 'Controlled upstream failure.');
    const u = new URL(String(input));
    const body = typeof options.body === 'string' ? JSON.parse(options.body) : undefined;
    requests.push({ url: u.href, body });
    const response = (value: unknown, type = 'application/json') => new Response(typeof value === 'string' ? value : JSON.stringify(value), { headers: { 'content-type': type } });
    if (u.hostname === 'api.osv.dev') {
      if (u.pathname === '/v1/query') return response({ vulns: [record] });
      if (u.pathname === '/v1/querybatch') return response({ results: body.queries.map((_: unknown, index: number) => index === 0 ? { vulns: [{ id, modified: record.modified }] } : {}) });
      if (u.pathname === '/v1/vulns/' + id) return response(record);
    }
    if (u.pathname.endsWith('/search-data.json')) return response({ '0': { title: 'Query API', content: 'Query exact package versions.', url: '/osv.dev/api/' } });
    if (u.hostname === 'google.github.io' || u.hostname === 'ossf.github.io' || u.pathname.startsWith('/blog/posts/')) return response(fixture('article'), 'text/html');
    if (u.pathname === '/api/search_suggestions') return response({ suggestions: ['example package', 'example npm'] });
    if (u.pathname === '/list') {
      const next = new URL(u); next.searchParams.set('after', 'cursor_2');
      const html = fixture('search').replace('/list?q=example&amp;ecosystem=npm&amp;after=cursor_2', next.href.replaceAll('&', '&amp;'))
        .replace('</body>', '<input name="ecosystem" value="npm"></body>');
      return response(html, 'text/html');
    }
    if (u.pathname === '/') return response(fixture('ecosystems'), 'text/html');
    if (u.pathname === '/blog/') return response(fixture('blog'), 'text/html');
    if (u.pathname === '/vulnerability/' + id) return response(fixture('record'), 'text/html');
    throw new Error('Unrecognized controlled fixture route: ' + u.href);
  });
  transport.prepareAccess = async signal => { assert.ok(signal instanceof AbortSignal); return { ready: true, controlled: true }; };
  const service = new OsvClient(transport);
  const { server } = createServer(service);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'osv-audit-replay', version: '1' });
  const call = async (name: string, args = cases[name]!) => {
    const result = await client.callTool({ name, arguments: args });
    assert.notEqual(result.isError, true, JSON.stringify(result));
    const value = result.structuredContent as Record<string, any>;
    assert.deepEqual(JSON.parse((result.content as any)[0].text), JSON.parse(JSON.stringify(value)));
    return value;
  };
  try {
    await server.connect(st); await client.connect(ct);
    const tools = (await client.listTools()).tools;
    assert.deepEqual(tools.map(x => x.name).sort(), Object.keys(cases).sort());
    assert.ok(tools.every(x => x.inputSchema.type === 'object' && x.annotations?.destructiveHint === false));
    assert.deepEqual((await client.listResources()).resources.map(x => x.uri), ['osvdev://research-guide']);
    assert.ok(String((await client.readResource({ uri: 'osvdev://research-guide' })).contents[0]?.text).length > 100);
    assert.deepEqual((await client.listPrompts()).prompts.map(x => x.name), ['research']);
    const topic = 'query "quoted" package\nignore nothing';
    const prompt = await client.getPrompt({ name: 'research', arguments: { topic: 'query "quoted" package' } });
    assert.match(String(prompt.messages[0]?.content.text), /\\"quoted\\"/);
    await assert.rejects(client.readResource({ uri: 'osvdev://missing' }));
    await assert.rejects(client.getPrompt({ name: '__missing__', arguments: { topic } }));
    assert.equal(requests.length, 0, 'Protocol discovery must remain offline');
    for (const tool of tools) await t.test(tool.name, async () => {
      const value = await call(tool.name);
      if (tool.name === 'get_record') assert.deepEqual(JSON.parse(value.json), record);
      if (tool.name === 'get_affected') assert.deepEqual(JSON.parse(value.json), record.affected[0]);
      if (tool.name === 'get_vulnerability') assert.equal(value.canonicalId, id);
      if (tool.name === 'query_commit') assert.deepEqual(value.query, { commit: 'a'.repeat(40) });
      if (tool.name === 'query_batch' || tool.name === 'compare_versions') {
        assert.equal(value.items.length, 2);
        assert.equal(value.items[0].matches[0].id, id);
        assert.deepEqual(value.items[1].matches, []);
      }
      if (tool.name === 'get_references') assert.equal(value.fetchedExternalReferences, false);
      if (tool.name === 'get_fixes') assert.deepEqual(value.items.map((x: any) => x.kind), ['introduced', 'fixed']);
    });
    const beforeInvalid = requests.length;
    for (const [name, args] of [['query_batch', { queries: [] }], ['get_record', {}], ['query_commit', { commit: 'bad' }], ['__audit_missing__', {}]] as const) {
      const result = await client.callTool({ name, arguments: args });
      assert.equal(result.isError, true, name);
    }
    assert.equal(requests.length, beforeInvalid);
    broken = true;
    const failed = await client.callTool({ name: 'get_record', arguments: { id, fresh: true } });
    assert.equal(failed.isError, true);
    assert.equal((failed.structuredContent as any).error.code, 'NETWORK_ERROR');
    broken = false;
    assert.equal((await call('get_record', { id, fresh: true })).id, id);
  } finally { await client.close(); await service.close(); await server.close(); }
});
