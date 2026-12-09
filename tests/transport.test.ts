import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readConfig, type Config } from '../src/config.js';
import { AppError, errorPayload } from '../src/errors.js';
import { boundedBody, MAX_BODY_BYTES, Transport, validateSourceUrl } from '../src/transport.js';

const html = '<!doctype html><html><title>OSV</title><main>Source document</main></html>';
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
const doc = (body = html, status = 200, headers: Record<string, string> = {}) => new Response(body, { status, headers: { 'content-type': 'text/html; charset=utf-8', ...headers } });
const config = (overrides: Partial<Config> = {}): Config => ({ ...readConfig({}), requestIntervalMs: 0, solverAutoStart: false, ...overrides });
const code = (expected: string) => (error: unknown) => error instanceof AppError && error.code === expected;
const tick = () => new Promise(resolve => setImmediate(resolve));

test('source URL allowlist rejects foreign routes, userinfo, encoded separators and non-HTTPS', () => {
  for (const input of ['https://osv.dev/list?q=log4j', 'https://api.osv.dev/v1/vulns/CVE-2021-44228',
    'https://google.github.io/osv.dev/api/', 'https://ossf.github.io/osv-schema/', 'https://osv.dev/blog/index.xml']) assert.ok(validateSourceUrl(input));
  for (const input of ['http://osv.dev/list', 'https://osv.dev.evil.test/list', 'https://evil@osv.dev/list',
    'https://osv.dev/list?redirect=https://evil.test', 'https://google.github.io/other/',
    'https://api.osv.dev/v1/vulns/a%2fb', 'https://osv.dev/static/file.js', 'https://osv.dev:8443/list',
    'https://osv.dev/vulnerability/a#part', 'https://ossf.github.io/other/']) assert.throws(() => validateSourceUrl(input), code('INVALID_URL'));
});

test('search routes reject duplicate or oversized parameters and validate JSON discovery routes', () => {
  assert.ok(validateSourceUrl('https://osv.dev/api/search_suggestions?q=log4j'));
  assert.ok(validateSourceUrl('https://google.github.io/osv.dev/assets/js/search-data.json'));
  for (const input of ['https://osv.dev/list?q=one&q=two', 'https://osv.dev/list?ecosystem=Go&ecosystem=npm',
    'https://osv.dev/list?after=x&after=y', 'https://osv.dev/list?toString=x', 'https://osv.dev/list?__proto__=x', `https://osv.dev/list?q=${'a'.repeat(301)}`,
    `https://osv.dev/list?ecosystem=${'a'.repeat(201)}`, `https://osv.dev/list?after=${'a'.repeat(2049)}`,
    'https://osv.dev/api/search_suggestions?q=one&q=two', 'https://osv.dev/api/search_suggestions?q=one&ecosystem=Go',
    `https://osv.dev/api/search_suggestions?q=${'a'.repeat(301)}`, 'https://osv.dev/list?q=a%00b',
    'https://google.github.io/osv.dev/assets/js/search-data.json?q=any']) assert.throws(() => validateSourceUrl(input), code('INVALID_URL'));
});

test('JSON discovery endpoints return website_json and never use browser recovery', async () => {
  for (const mode of ['auto', 'solver'] as const) {
    let calls = 0;
    const transport = new Transport(config({ mode }), (async (_input: unknown, init: RequestInit) => {
      calls++; assert.equal(new Headers(init.headers).get('Accept'), 'application/json'); return json({ sample: true });
    }) as typeof fetch);
    try {
      const suggestions = await transport.get('https://osv.dev/api/search_suggestions?q=log4j');
      const docs = await transport.get('https://google.github.io/osv.dev/assets/js/search-data.json');
      assert.equal(suggestions.transport, 'website_json'); assert.equal(docs.transport, 'website_json');
      assert.equal(calls, 2); assert.equal(transport.status().helperRequests, 0);
    } finally { await transport.close(); }
    const denied = new Transport(config({ mode }), (async () => { calls++; return doc('<html><title>Just a moment...</title></html>', 403); }) as typeof fetch);
    try { await assert.rejects(denied.get('https://osv.dev/api/search_suggestions?q=x'), code('CHALLENGE_REQUIRED')); assert.equal(denied.status().helperRequests, 0); }
    finally { await denied.close(); }
  }
  const malformed = new Transport(config(), (async () => new Response('{invalid', { headers: { 'content-type': 'application/json' } })) as typeof fetch);
  try { await assert.rejects(malformed.get('https://osv.dev/api/search_suggestions?q=x'), code('INVALID_RESPONSE')); assert.equal(malformed.status().cacheEntries, 0); }
  finally { await malformed.close(); }
});

test('vulnerability aliases may redirect to a canonical advisory on the same source origin', async () => {
  const transport = new Transport(config(), (async input => String(input).endsWith('/CVE-2021-44228')
    ? new Response('', { status: 302, headers: { location: '/vulnerability/GHSA-jfh8-c2jp-5v3q' } }) : doc()) as typeof fetch);
  try { assert.equal((await transport.get('https://osv.dev/vulnerability/CVE-2021-44228')).url, 'https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q'); }
  finally { await transport.close(); }
});

test('startup and local status do not fetch or start a helper', async () => {
  let requests = 0;
  const transport = new Transport(config(), (async () => { requests++; throw Error('unexpected'); }) as typeof fetch);
  assert.equal(transport.status().requests, 0); assert.equal(requests, 0);
  await transport.close(); assert.equal(requests, 0);
});

test('cache records original time and digest, isolates POST bodies, supports fresh and clearing', async () => {
  let requests = 0;
  const transport = new Transport(config(), (async (url: string | URL | Request) => {
    requests++; return String(url).includes('/v1/') ? json({ vulns: [{ id: String(requests) }] }) : doc();
  }) as typeof fetch);
  try {
    const one = await transport.get('https://osv.dev/list?q=log4j');
    const two = await transport.get('https://osv.dev/list?q=log4j');
    assert.equal(two.fromCache, true); assert.equal(two.fetchedAt, one.fetchedAt); assert.equal(two.sha256, one.sha256); assert.equal(one.sha256.length, 64);
    await transport.get('https://osv.dev/list?q=log4j', { fresh: true });
    const a = await transport.post('https://api.osv.dev/v1/query', { version: '1' });
    const b = await transport.post('https://api.osv.dev/v1/query', { version: '2' });
    assert.notEqual(a.body, b.body); assert.equal(a.transport, 'official_api'); assert.equal(requests, 4);
    assert.equal(transport.clearCache(), 3); assert.equal(transport.status().cacheBytes, 0);
    await transport.get('https://osv.dev/list?q=log4j'); assert.equal(requests, 5);
  } finally { await transport.close(); }
});

test('native continuation sends Turbo-Frame and rejects cursor-stripping redirects', async () => {
  let supplied = '';
  const transport = new Transport(config({ mode: 'http' }), (async (_url: unknown, init: RequestInit) => {
    supplied = new Headers(init.headers).get('Turbo-Frame') ?? '';
    return new Response('', { status: 302, headers: { location: '/list?q=log4j' } });
  }) as typeof fetch);
  try {
    await assert.rejects(transport.get('https://osv.dev/list?q=log4j&after=123_ID'), code('PAGINATION_CHANGED'));
    assert.equal(supplied, 'vulnerability-table-page');
  } finally { await transport.close(); }
});

test('redirects are checked before following and POST never redirects', async () => {
  for (const location of ['https://example.org/', 'http://127.0.0.1/', '/static/file.js', 'https://api.osv.dev/v1/vulns/CVE-2021-44228']) {
    let count = 0;
    const transport = new Transport(config(), (async () => { count++; return new Response('', { status: 302, headers: { location } }); }) as typeof fetch);
    try { await assert.rejects(transport.get('https://osv.dev/list'), code('UNSAFE_REDIRECT')); assert.equal(count, 1); }
    finally { await transport.close(); }
  }
  const transport = new Transport(config(), (async () => new Response('', { status: 307, headers: { location: '/v1/querybatch' } })) as typeof fetch);
  try { await assert.rejects(transport.post('https://api.osv.dev/v1/query', {}), code('UNSAFE_REDIRECT')); }
  finally { await transport.close(); }
  const changedRoute = new Transport(config(), (async () => new Response('', { status: 302, headers: { location: '/vulnerability/CVE-2021-44228?after=123_ID&q=x' } })) as typeof fetch);
  try { await assert.rejects(changedRoute.get('https://osv.dev/list?q=x&after=123_ID'), code('PAGINATION_CHANGED')); }
  finally { await changedRoute.close(); }
});

test('429 and 503 honor Retry-After cooldown, without immediate retry or bypass', async () => {
  for (const status of [429, 503]) {
    let count = 0;
    const transport = new Transport(config(), (async () => { count++; return doc('wait', status, { 'retry-after': '2' }); }) as typeof fetch);
    try {
      await assert.rejects(transport.get('https://osv.dev/list'), error => {
        assert.ok(code('RATE_LIMITED')(error)); assert.equal((error as AppError).details.retryAfterMs, 2000); return true;
      });
      await assert.rejects(transport.get('https://osv.dev/list?q=other'), code('RATE_LIMITED'));
      assert.equal(count, 1); assert.equal(transport.status().helperRequests, 0);
      // Separate origins do not inherit one another's cooldowns.
      await assert.rejects(transport.get('https://api.osv.dev/v1/vulns/test'), code('RATE_LIMITED')); assert.equal(count, 2);
    } finally { await transport.close(); }
  }
});

test('declared and streamed oversized bodies are rejected and never cached', async () => {
  const transport = new Transport(config(), (async () => doc(html, 200, { 'content-length': String(MAX_BODY_BYTES + 1) })) as typeof fetch);
  try { await assert.rejects(transport.get('https://osv.dev/list'), code('RESPONSE_TOO_LARGE')); assert.equal(transport.status().cacheEntries, 0); }
  finally { await transport.close(); }
  const response = new Response(new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array(8)); controller.enqueue(new Uint8Array(8)); controller.close(); } }));
  await assert.rejects(boundedBody(response, new AbortController().signal, 12), code('RESPONSE_TOO_LARGE'));
});

test('timeouts and explicit cancellation bound a fetch implementation that ignores abort', async () => {
  const transport = new Transport(config({ timeoutMs: 20 }), (() => new Promise(() => {})) as typeof fetch);
  try {
    await assert.rejects(transport.get('https://osv.dev/list'), code('TIMEOUT'));
    assert.equal(transport.status().cacheEntries, 0);
  } finally { await transport.close(); }
  const other = new Transport(config(), (() => new Promise(() => {})) as typeof fetch);
  const controller = new AbortController();
  const reading = other.get('https://osv.dev/list', { signal: controller.signal });
  controller.abort(); await assert.rejects(reading, code('CANCELLED')); await other.close();
});

test('queue waits share the operation deadline and queue admission is bounded', async () => {
  const transport = new Transport(config({ operationTimeoutMs: 25, timeoutMs: 1000 }), (() => new Promise(() => {})) as typeof fetch);
  const reads = Array.from({ length: 32 }, (_, index) => transport.get(`https://osv.dev/list?q=${index}`));
  const collected = Promise.allSettled(reads);
  await assert.rejects(transport.get('https://osv.dev/list?q=overflow'), code('CLIENT_BUSY'));
  const results = await collected; assert.equal(results.filter(r => r.status === 'rejected' && code('TIMEOUT')(r.reason)).length, 32);
  await transport.close();
});

test('close cancels in-flight work and prevents late source/cache success', async () => {
  let finish!: (value: Response) => void;
  const transport = new Transport(config(), (() => new Promise(resolve => { finish = resolve; })) as typeof fetch);
  const reading = transport.get('https://osv.dev/list');
  const collected = assert.rejects(reading, code('TRANSPORT_CLOSED'));
  await tick(); await transport.close(); await collected;
  finish(doc()); await tick(); assert.equal(transport.status().cacheEntries, 0);
  await assert.rejects(transport.get('https://osv.dev/list'), code('TRANSPORT_CLOSED'));
});

test('HTML challenges recover through a local helper and report synthetic status as null', async () => {
  for (const challengeStatus of [200, 403, 503]) {
  const requested: string[] = [];
  const transport = new Transport(config(), (async (input: string | URL | Request, init: RequestInit) => {
    const url = String(input); requested.push(url);
    if (url === 'http://127.0.0.1:8191/') return json({ msg: 'FlareSolverr is ready!', version: '3.5.2' });
    if (url === 'http://127.0.0.1:8191/v1') {
      const payload = JSON.parse(init.body as string); assert.equal(payload.cmd, 'request.get'); assert.equal(payload.url, 'https://osv.dev/list');
      return json({ status: 'ok', solution: { url: payload.url, response: html, status: 200 } });
    }
    return doc('<html><title>Just a moment...</title><script>_cf_chl_opt={}</script></html>', challengeStatus);
  }) as typeof fetch);
  try {
    const result = await transport.get('https://osv.dev/list');
    assert.equal(result.transport, 'solver_html'); assert.equal(result.status, null); assert.equal(result.body, html);
    assert.equal(transport.status().challengeRecoveries, 1); assert.equal(requested.length, 3);
  } finally { await transport.close(); }
  }
});

test('RSS MIME types are accepted while unexpected document types fail', async () => {
  for (const contentType of ['application/rss+xml; charset=utf-8', 'application/atom+xml']) {
    const transport = new Transport(config(), (async () => new Response('<rss><channel/></rss>', { headers: { 'content-type': contentType } })) as typeof fetch);
    try { assert.equal((await transport.get('https://osv.dev/blog/index.xml')).contentType, contentType); }
    finally { await transport.close(); }
  }
  const transport = new Transport(config(), (async () => new Response('invalid', { headers: { 'content-type': 'application/octet-stream' } })) as typeof fetch);
  try { await assert.rejects(transport.get('https://osv.dev/list'), code('INVALID_RESPONSE')); }
  finally { await transport.close(); }
});

test('helper refuses unresolved challenges, forged URLs and unsupported native continuation', async () => {
  for (const solution of [
    { url: 'https://example.org/', response: html, status: 200 },
    { url: 'https://osv.dev/list?q=changed', response: html, status: 200 },
    { url: 'https://osv.dev/list', response: '<html><title>Just a moment...</title></html>', status: 200 },
    { url: 'https://osv.dev/list', response: html, status: '200' },
  ]) {
    const transport = new Transport(config({ mode: 'solver' }), (async input => String(input).endsWith('/v1') ? json({ status: 'ok', solution }) : json({ msg: 'FlareSolverr is ready!', version: '3.5.2' })) as typeof fetch);
    try { await assert.rejects(transport.get('https://osv.dev/list')); assert.equal(transport.status().cacheEntries, 0); }
    finally { await transport.close(); }
  }
  let calls = 0;
  const transport = new Transport(config({ mode: 'solver' }), (async () => { calls++; return doc(); }) as typeof fetch);
  try { await assert.rejects(transport.get('https://osv.dev/list?after=123_ID'), code('PAGINATION_TRANSPORT_UNSUPPORTED')); assert.equal(calls, 0); }
  finally { await transport.close(); }
});

test('helper permits narrow advisory canonical and missing-record redirects', async () => {
  for (const target of ['https://osv.dev/vulnerability/GHSA-example-1234-5678', 'https://osv.dev/list?q=CVE-2025-10000']) {
    const transport = new Transport(config({ mode: 'solver' }), (async input => String(input).endsWith('/v1')
      ? json({ status: 'ok', solution: { url: target, response: html, status: 200 } })
      : json({ msg: 'FlareSolverr is ready!', version: '3.5.2' })) as typeof fetch);
    try { assert.equal((await transport.get('https://osv.dev/vulnerability/CVE-2025-10000')).url, target); }
    finally { await transport.close(); }
  }
  for (const target of ['https://osv.dev/list?q=different', 'https://osv.dev/list?q=CVE-2025-10000&ecosystem=npm', 'https://osv.dev/blog/']) {
    const transport = new Transport(config({ mode: 'solver' }), (async input => String(input).endsWith('/v1')
      ? json({ status: 'ok', solution: { url: target, response: html, status: 200 } })
      : json({ msg: 'FlareSolverr is ready!', version: '3.5.2' })) as typeof fetch);
    try { await assert.rejects(transport.get('https://osv.dev/vulnerability/CVE-2025-10000'), code('UNSAFE_REDIRECT')); }
    finally { await transport.close(); }
  }
});

test('API access never falls back to HTML, errors never echo source or exception text', async () => {
  let calls = 0;
  const transport = new Transport(config(), (async () => { calls++; return doc('<html><title>Just a moment...</title></html>', 403); }) as typeof fetch);
  try { await assert.rejects(transport.post('https://api.osv.dev/v1/query', {}), code('ACCESS_DENIED')); assert.equal(calls, 1); }
  finally { await transport.close(); }
  assert.equal(JSON.stringify(errorPayload(new Error('secret-cookie-token'))).includes('secret'), false);
});
