import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { OsvClient, normalizeId, queryBody } from '../src/service.js';
import { Transport } from '../src/transport.js';
import { readConfig } from '../src/config.js';

const fixture = (name: string) => readFileSync(new URL('./fixtures/' + name + '.html', import.meta.url), 'utf8');
const id = 'GHSA-example-1234-5678';
const minimal = { id, modified: '2025-03-05T06:07:08Z', published: '2025-03-04T05:06:07Z', summary: 'Example' };
const config = readConfig({ OSVDEV_TRANSPORT: 'http', OSVDEV_REQUEST_INTERVAL_MS: '0' });
const response = (value: unknown, type = 'application/json') => new Response(typeof value === 'string' ? value : JSON.stringify(value), { headers: { 'content-type': type } });

test('package and commit inputs preserve upstream semantics and reject ambiguous identity', () => {
  assert.deepEqual(queryBody({ name: 'org.example:core', ecosystem: 'Maven', version: '1.2.3', pageToken: 'opaque' }), {
    package: { name: 'org.example:core', ecosystem: 'Maven' }, version: '1.2.3', page_token: 'opaque',
  });
  assert.deepEqual(queryBody({ purl: 'pkg:npm/%40scope/example@1.2.3' }), { package: { purl: 'pkg:npm/%40scope/example@1.2.3' } });
  assert.deepEqual(queryBody({ purl: 'pkg:npm/@scope/example', version: '1.2.3' }), { package: { purl: 'pkg:npm/@scope/example' }, version: '1.2.3' });
  assert.deepEqual(queryBody({ commit: 'A'.repeat(40) }), { commit: 'a'.repeat(40) });
  for (const bad of [{}, { name: 'core' }, { ecosystem: 'npm' }, { purl: 'pkg:npm/core', name: 'core' },
    { purl: 'pkg:npm/core@1', version: '2' }, { commit: 'a'.repeat(40), version: '1' }, { commit: 'abcd' }]) {
    assert.throws(() => queryBody(bad), { code: 'INVALID_INPUT' });
  }
  assert.equal(normalizeId('https://osv.dev/vulnerability/' + id), id);
  for (const bad of ['../file', 'https://example.org/vulnerability/' + id, 'https://osv.dev/vulnerability/x%2Fy', 'https://osv.dev/vulnerability/' + id + '?q=x']) {
    assert.throws(() => normalizeId(bad), { code: 'INVALID_INPUT' });
  }
});

test('local search continuation requires source fingerprint and advances local items before upstream cursor', async () => {
  const html = fixture('search').replace('</div><turbo-frame id="vulnerability-table-page-next">', '</div><div class="vuln-table-row mdc-data-table__row"><a href="/vulnerability/OSV-2025-2">OSV-2025-2</a><span class="vuln-summary">Second</span></div><turbo-frame id="vulnerability-table-page-next">');
  const client = new OsvClient(new Transport(config, async () => response(html, 'text/html')));
  try {
    const args = { query: 'example', ecosystem: 'npm', maxItems: 1 };
    const first = await client.execute('search_vulnerabilities', args);
    assert.equal(first.items[0].id, id);
    assert.equal(first.pagination.next.itemOffset, 1);
    assert.equal(first.pagination.next.snapshotId, first.source.snapshotId);
    await assert.rejects(client.execute('search_vulnerabilities', { ...args, itemOffset: 1 }), { code: 'SNAPSHOT_REQUIRED' });
    await assert.rejects(client.execute('search_vulnerabilities', { ...args, itemOffset: 1, snapshotId: 'a'.repeat(64) }), { code: 'SNAPSHOT_CHANGED' });
    const next = await client.execute('search_vulnerabilities', { ...args, ...first.pagination.next });
    assert.equal(next.items[0].id, 'OSV-2025-2');
    assert.deepEqual(next.pagination.next, { after: 'cursor_2', itemOffset: 0 });
    assert.equal(next.completeDatabase, false);
  } finally { await client.close(); }
});

test('HTML alias redirects preserve requested/canonical IDs; missing IDs do not become search results', async () => {
  const client = new OsvClient(new Transport(config, async input => {
    const url = new URL(String(input));
    if (url.pathname.endsWith('/CVE-2025-10000')) return new Response(null, { status: 302, headers: { location: '/vulnerability/' + id } });
    if (url.pathname.endsWith('/MISSING')) return new Response(null, { status: 302, headers: { location: '/list?q=MISSING' } });
    return response(fixture('record'), 'text/html');
  }));
  try {
    const result = await client.execute('get_vulnerability', { id: 'CVE-2025-10000', maxContentChars: 1000 });
    assert.equal(result.requestedId, 'CVE-2025-10000');
    assert.equal(result.canonicalId, id);
    assert.equal(result.source.url, 'https://osv.dev/vulnerability/' + id);
    assert.equal(result.originalSource, 'https://github.com/advisories/' + id);
    assert.equal(result.withdrawn, '2025-03-06T07:08:09Z');
    await assert.rejects(client.execute('get_vulnerability', { id: 'MISSING' }), { code: 'NOT_FOUND' });
  } finally { await client.close(); }
});

test('exact JSON and affected-entry windows reconstruct all unknown fields without silent truncation', async () => {
  const record = { ...minimal, details: '😀'.repeat(150), unknown_extension: { retained: true }, affected: [{
    package: { name: 'example', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }, { introduced: '3.0.0' }, { limit: '4.0.0' }] }],
    versions: ['1.0.0', '1.5.0'], ecosystem_specific: { future: ['kept'] },
  }] };
  const client = new OsvClient(new Transport(config, async () => response(record)));
  try {
    for (const tool of ['get_record', 'get_affected']) {
      let contentOffset = 0, snapshotId: string | undefined, output = '';
      for (let iteration = 0; iteration < 100; iteration++) {
        const part = await client.execute(tool, { id, contentOffset, maxContentChars: 100, snapshotId });
        output += part.json; snapshotId = part.source.snapshotId;
        if (part.coverage.nextOffset === null) break;
        contentOffset = part.coverage.nextOffset;
      }
      assert.deepEqual(JSON.parse(output), tool === 'get_record' ? record : record.affected[0]);
    }
    await assert.rejects(client.execute('get_affected', { id, affectedIndex: 9 }), { code: 'INDEX_OUT_OF_RANGE' });
    const fixes = await client.execute('get_fixes', { id });
    assert.deepEqual(fixes.items.map((item: any) => item.kind), ['introduced', 'fixed', 'introduced', 'limit']);
    assert.match(fixes.interpretation, /limit is not a fix/);
  } finally { await client.close(); }
});

test('official query retains upstream page token and distinguishes complete, local and upstream coverage', async () => {
  const client = new OsvClient(new Transport(config, async (_url, init) => {
    const body = JSON.parse(String(init?.body));
    assert.equal(body.package.name, 'example');
    return response({ vulns: [minimal, { ...minimal, id: 'OSV-2025-2' }], next_page_token: 'opaque' });
  }));
  try {
    const query = { name: 'example', ecosystem: 'npm', version: '1.0.0', maxItems: 1 };
    const first = await client.execute('query_package', query);
    assert.equal(first.coverage.completeQuery, false);
    assert.equal(first.coverage.nextPageToken, 'opaque');
    const next = await client.execute('query_package', { ...query, ...first.coverage.next });
    assert.deepEqual(next.coverage.next, { pageToken: 'opaque', itemOffset: 0 });
    assert.equal(next.items[0].id, 'OSV-2025-2');
  } finally { await client.close(); }
});

test('batch associates sparse result entries to original queries and exposes per-item tokens', async () => {
  const client = new OsvClient(new Transport(config, async () => response({ results: [{ vulns: [minimal], next_page_token: 'more' }, {}] })));
  try {
    const result = await client.execute('query_batch', { queries: [{ name: 'example', ecosystem: 'npm', version: '1.0.0' }, { commit: 'a'.repeat(40) }] });
    assert.equal(result.items[0].query.version, '1.0.0');
    assert.equal(result.items[0].nextPageToken, 'more');
    assert.equal(result.items[1].query.commit, 'a'.repeat(40));
    assert.deepEqual(result.items[1].matches, []);
    assert.equal(result.coverage.completeAllQueries, false);
  } finally { await client.close(); }
  const malformed = new OsvClient(new Transport(config, async () => response({ results: [] })));
  try { await assert.rejects(malformed.execute('query_batch', { queries: [{ name: 'example', ecosystem: 'npm' }] }), { code: 'PARSE_ERROR' }); }
  finally { await malformed.close(); }
});

test('HTTP-200 error envelopes and changed query shapes never become successful empty matches', async () => {
  for (const value of [{ code: 500, message: 'upstream error' }, { unexpected: 'shape' }, { error: 'failure' }]) {
    for (const batch of [false, true]) {
      const client = new OsvClient(new Transport(config, async () => response(batch ? { results: [value] } : value)));
      try {
        await assert.rejects(client.execute(batch ? 'query_batch' : 'query_package', batch
          ? { queries: [{ name: 'example', ecosystem: 'npm' }] } : { name: 'example', ecosystem: 'npm' }), { code: 'PARSE_ERROR' });
      } finally { await client.close(); }
    }
  }
  const client = new OsvClient(new Transport(config, async () => response({})));
  try { assert.deepEqual((await client.execute('query_package', { name: 'example', ecosystem: 'npm' })).items, []); }
  finally { await client.close(); }
});

test('serial advisory reads retain partial failures and stop immediately on source cooldown', async () => {
  let requests = 0;
  const client = new OsvClient(new Transport(config, async () => { requests++; return new Response('', { status: 429, headers: { 'Retry-After': '20' } }); }));
  try {
    const result = await client.execute('read_vulnerabilities', { ids: [id, 'OSV-2025-2', 'OSV-2025-3'] });
    assert.equal(requests, 1);
    assert.equal(result.items[0].error.code, 'RATE_LIMITED');
    assert.deepEqual(result.coverage.unvisited, ['OSV-2025-2', 'OSV-2025-3']);
    assert.equal(result.coverage.stopped, true);
  } finally { await client.close(); }
});

test('documentation matching reports its finite index and blocks arbitrary references', async () => {
  const index = { '0': { title: 'Pagination API', content: 'Use page_token to continue exact API queries.', url: '/osv.dev/post-v1-query/#pagination' },
    '1': { title: 'FAQ', content: 'Package names', url: '/osv.dev/faq/' } };
  const client = new OsvClient(new Transport(config, async () => response(index)));
  try {
    const result = await client.execute('search_documentation', { query: 'pagination token', match: 'all' });
    assert.equal(result.items.length, 1);
    assert.equal(result.coverageScope.indexedSections, 2);
    assert.equal(result.items[0].url, 'https://google.github.io/osv.dev/post-v1-query/#pagination');
    await assert.rejects(client.execute('read_documentation', { url: 'https://example.org/osv.dev/' }), { code: 'INVALID_URL' });
  } finally { await client.close(); }
});
