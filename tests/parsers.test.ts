import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { arrayWindow, parseArticle, parseBlog, parseEcosystems, parseSearch, parseVulnerability, textWindow, validateRecord } from '../src/parsers.js';

const fixture = (name: string) => readFileSync(new URL('./fixtures/' + name + '.html', import.meta.url), 'utf8');
const recordId = 'GHSA-example-1234-5678';
const recordUrl = 'https://osv.dev/vulnerability/' + recordId;
const searchUrl = 'https://osv.dev/list?q=example&ecosystem=npm';

test('native search preserves exact IDs, UTC publication, source rows, and next URL', () => {
  const result = parseSearch(fixture('search'), searchUrl);
  assert.deepEqual(result.items, [{ id: recordId, url: recordUrl, packages: ['npm:example', 'npm:example-core'], summary: 'Example advisory', published: '2025-03-04T05:06:07Z', attributes: ['Fix available'] }]);
  assert.equal(result.nextUrl, 'https://osv.dev/list?q=example&ecosystem=npm&after=cursor_2');
  assert.equal(result.empty, false);
});

test('native turbo-frame fragments parse without a complete HTML document', () => {
  const html = fixture('search').replace(/^[\s\S]*?<turbo-frame id="vulnerability-table-page">/u, '<turbo-frame id="vulnerability-table-page">').replace(/<\/div><\/turbo-frame><\/body>[\s\S]*$/u, '');
  const result = parseSearch(html, searchUrl);
  assert.equal(result.items[0]?.id, recordId);
});

test('empty results require an explicit native no-results marker', () => {
  assert.deepEqual(parseSearch(fixture('empty-search'), 'https://osv.dev/list?q=doesnotexist'), { items: [], nextUrl: null, empty: true });
  for (const html of ['<html><body><div id="app"></div></body></html>', '<div class="vuln-table-rows"></div>', '<title>Just a moment...</title><div class="vuln-table-rows"><span class="no-results">No results</span></div>']) {
    assert.throws(() => parseSearch(html, searchUrl), { code: 'PARSE_ERROR' });
  }
});

test('search rejects changed filters, foreign URLs, repeats, and duplicate source IDs', () => {
  const html = fixture('search');
  const href = '/list?q=example&amp;ecosystem=npm&amp;after=cursor_2';
  for (const bad of ['https://example.org/list?q=example&amp;ecosystem=npm&amp;after=cursor_2', '/list?q=other&amp;ecosystem=npm&amp;after=cursor_2', '/list?q=example&amp;after=cursor_2', '/list?q=example&amp;ecosystem=npm', '/list?q=example&amp;ecosystem=npm&amp;after=cursor_2&amp;other=1']) {
    assert.throws(() => parseSearch(html.replace(href, bad), searchUrl), { code: 'PARSE_ERROR' });
  }
  assert.throws(() => parseSearch(html, searchUrl + '&after=cursor_2'), { code: 'PARSE_ERROR' });
  const row = /<div role="row"[\s\S]*?<\/div><turbo-frame/u.exec(html)?.[0].replace('<turbo-frame', '') ?? '';
  assert.throws(() => parseSearch(html.replace('</div><turbo-frame id="vulnerability-table-page-next">', '</div>' + row + '<turbo-frame id="vulnerability-table-page-next">'), searchUrl), { code: 'PARSE_ERROR' });
});

test('malformed percent and UTF-8 source paths fail as source parsing errors', () => {
  const paths = ['%', '%GG', '%E0%A4%A', '%C0%AF', '%ED%A0%80', '%F4%90%80%80'];
  for (const path of paths) {
    const search = fixture('search').replace('href="/vulnerability/' + recordId + '"', 'href="/vulnerability/' + path + '"');
    assert.throws(() => parseSearch(search, searchUrl), { code: 'PARSE_ERROR' });
    for (const id of ['CVE-2025-10000', 'GHSA-related-1234-5678', 'UBUNTU-CVE-2025-10000', 'DEBIAN-CVE-2025-10000']) {
      const advisory = fixture('record').replace('href="/vulnerability/' + id + '"', 'href="/vulnerability/' + path + '"');
      assert.throws(() => parseVulnerability(advisory, recordUrl, recordId), { code: 'PARSE_ERROR' });
    }
  }
  const encoded = fixture('search').replace('href="/vulnerability/GHSA-', 'href="/vulnerability/%47HSA-');
  assert.equal(parseSearch(encoded, searchUrl).items[0]?.id, recordId);
  const advisory = fixture('record').replace('href="/vulnerability/CVE-', 'href="/vulnerability/%43VE-');
  assert.deepEqual(parseVulnerability(advisory, recordUrl, recordId).aliases, ['CVE-2025-10000']);
});

test('ecosystem counts exclude tooltip words and options do not invent counts', () => {
  assert.deepEqual(parseEcosystems(fixture('ecosystems')), [
    { name: 'npm', count: 42, url: 'https://osv.dev/list?ecosystem=npm' },
    { name: 'PyPI', count: null, url: 'https://osv.dev/list?ecosystem=PyPI' },
  ]);
  assert.throws(() => parseEcosystems('<html></html>'), { code: 'PARSE_ERROR' });
});

test('HTML advisory preserves metadata, severity vector, Markdown, and all relationship roles', () => {
  const result = parseVulnerability(fixture('record'), recordUrl, recordId);
  assert.equal(result.id, recordId);
  assert.equal(result.summary, 'Example summary');
  assert.equal(result.modified, '2025-03-05T06:07:08Z');
  assert.equal(result.withdrawn, '2025-03-06T07:08:09Z');
  assert.deepEqual(result.aliases, ['CVE-2025-10000']);
  assert.deepEqual(result.related, ['GHSA-related-1234-5678']);
  assert.deepEqual(result.upstream, ['UBUNTU-CVE-2025-10000']);
  assert.deepEqual(result.downstream, ['DEBIAN-CVE-2025-10000']);
  assert.equal(result.severity[0]?.type, 'CVSS_V3');
  assert.equal(result.severity[0]?.score, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N');
  assert.match(result.details, /```\necho 'do not run'\n```/u);
  assert.doesNotMatch(result.details, /throw new Error/u);
  assert.deepEqual(result.references, [{ url: 'https://example.org/advisory' }]);
  assert.deepEqual(result.databaseSpecific, { severity: 'HIGH', cwe_ids: ['CWE-79'] });
  assert.deepEqual(result.affected[0], {
    package: { name: 'example', ecosystem: 'npm', purl: 'pkg:npm/example' },
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2.3' }] }],
    versions: ['1.0.0', '1.2.2'],
    database_specific: { source: 'https://github.com/example/advisories/blob/main/OSV-1.json' },
  });
});

test('single-package osv-tabs layout preserves exact Git repository and commit events', () => {
  const result = parseVulnerability(fixture('single-record'), 'https://osv.dev/vulnerability/OSV-2020-584', 'OSV-2020-584');
  assert.equal(result.affected.length, 1);
  assert.deepEqual(result.affected[0]?.package, { name: 'icu', ecosystem: 'OSS-Fuzz', purl: 'pkg:generic/icu' });
  assert.deepEqual(result.affected[0]?.ranges, [{ type: 'GIT', repo: 'https://github.com/unicode-org/icu.git', events: [
    { introduced: '6e5755a2a833bc64852eae12967d0a54d7adf629' }, { fixed: 'c43455749b914feef56b178b256f29b3016146eb' },
  ] }]);
});

test('zero introduced version inside native tooltip remains zero', () => {
  const html = fixture('record').replace('version-value">0</div>', 'version-value"><div class="tooltip">0<span class="tooltiptext">Unknown introduced version / All previous versions are affected</span></div></div>');
  const result = parseVulnerability(html, recordUrl, recordId);
  assert.deepEqual(result.affected[0]?.ranges?.[0]?.events[0], { introduced: '0' });
});

test('advisory mismatched IDs, missing metadata, malformed fields, and unknown event labels fail explicitly', () => {
  const html = fixture('record');
  assert.throws(() => parseVulnerability(html, recordUrl, 'CVE-2020-1234'), { code: 'PARSE_ERROR' });
  assert.throws(() => parseVulnerability('<html></html>', recordUrl, recordId), { code: 'PARSE_ERROR' });
  assert.throws(() => parseVulnerability(html.replace('2025-03-05T06:07:08Z', 'not a date'), recordUrl, recordId), { code: 'PARSE_ERROR' });
  assert.throws(() => parseVulnerability(html.replace('2025-03-06T07:08:09Z', 'not a date'), recordUrl, recordId), { code: 'PARSE_ERROR' });
  assert.throws(() => parseVulnerability(html.replace('Introduced</div>', 'Unknown</div>'), recordUrl, recordId), { code: 'PARSE_ERROR' });
  assert.throws(() => parseVulnerability(html.replace('{"severity":"HIGH","cwe_ids":["CWE-79"]}', 'garbage'), recordUrl, recordId), { code: 'PARSE_ERROR' });
});

test('official record validation preserves unknown schema fields and detects malformed payloads', () => {
  const record = { id: 'CVE-2025-10000', modified: '2025-03-05T06:07:08Z', future_schema_field: { extension: true }, affected: [{ package: { ecosystem: 'npm', name: 'example' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.3' }] }] }] };
  assert.equal(validateRecord(record), record);
  for (const invalid of [null, '<html>error</html>', { code: 404 }, { id: 'CVE-2025-10000' }, { id: 'CVE-2025-10000', modified: 'not a timestamp' }, { ...record, affected: [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '0', fixed: '1.2.3' }] }] }] }, { ...record, references: [{ url: 'https://example.org' }] }, { ...record, aliases: ['../escape'] }]) {
    assert.throws(() => validateRecord(invalid), { code: 'PARSE_ERROR' });
  }
  assert.throws(() => validateRecord(record, 'CVE-2025-99999'), { code: 'PARSE_ERROR' });
});

test('text windows preserve surrogate pairs, continuation coverage, and exact source reconstruction', () => {
  const original = 'a😀b𐐀c';
  let offset = 0;
  let output = '';
  for (let iteration = 0; iteration < 10; iteration++) {
    const part = textWindow(original, offset, 2);
    assert.ok(!/^[\uDC00-\uDFFF]/u.test(part.text));
    assert.ok(!/[\uD800-\uDBFF]$/u.test(part.text));
    output += part.text;
    if (part.coverage.nextOffset === null) break;
    assert.ok(part.coverage.nextOffset > offset);
    offset = part.coverage.nextOffset;
  }
  assert.equal(output, original);
  assert.equal(textWindow('😀', 0, 1).text, '😀');
  assert.equal(textWindow(original, 2, 2).coverage.offset, 1);
  assert.throws(() => textWindow(original, -1, 2), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => textWindow(original, 0, 0), { code: 'INVALID_ARGUMENT' });
  assert.deepEqual(arrayWindow([1, 2, 3, 4], 1, 2), { items: [2, 3], coverage: { totalItems: 4, offset: 1, nextOffset: 3, truncated: true } });
});

test('blog listing and docs article preserve native source links and original calendar dates', () => {
  assert.deepEqual(parseBlog(fixture('blog'), 'https://osv.dev/blog'), { items: [{ title: 'Example title', url: 'https://osv.dev/blog/posts/example/', published: '2025-03-04', summary: 'Useful technical summary.' }], nextUrl: null });
  const article = parseArticle(fixture('article'), 'https://google.github.io/osv.dev/api/');
  assert.equal(article.title, 'API');
  assert.equal(article.published, null);
  assert.deepEqual(article.links, [{ text: 'Quickstart', url: 'https://google.github.io/osv.dev/quickstart/' }]);
  assert.match(article.body, /curl https:\/\/api.osv.dev/u);
  assert.throws(() => parseArticle('<html><body>not found</body></html>', 'https://google.github.io/osv.dev/missing'), { code: 'PARSE_ERROR' });
});
