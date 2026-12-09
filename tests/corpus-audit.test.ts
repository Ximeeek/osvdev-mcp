import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { validateRecord, type OsvRecord } from '../src/parsers.js';
import { OsvClient } from '../src/service.js';
import { Transport } from '../src/transport.js';
import { readConfig } from '../src/config.js';

const text = (file: string) => readFileSync(new URL('fixtures/' + file, import.meta.url), 'utf8');
const corpus = JSON.parse(text('corpus-provenance.json'));
const records: OsvRecord[] = corpus.map((capture: any) => JSON.parse(text(capture.file)));
const clientFor = (record: OsvRecord) => new OsvClient(new Transport(readConfig({ OSVDEV_TRANSPORT: 'http', OSVDEV_REQUEST_INTERVAL_MS: '0' }), async () => new Response(JSON.stringify(record), { headers: { 'content-type': 'application/json' } })));

test('official corpus records retain exact identities, source dates, hashes, and their import provenance', () => {
  for (let index = 0; index < corpus.length; index++) {
    const capture = corpus[index];
    const record = records[index]!;
    assert.equal(createHash('sha256').update(text(capture.file)).digest('hex'), capture.sha256);
    assert.equal(capture.url, 'https://api.osv.dev/v1/vulns/' + record.id);
    assert.ok(Number.isFinite(Date.parse(capture.capturedAt)));
    assert.match(capture.scope, /not independent confirmations/);
    assert.equal(validateRecord(record, capture.id), record);
    assert.equal(record.published, capture.published);
    assert.equal(record.modified, capture.modified);
    assert.equal(record.withdrawn ?? null, capture.withdrawn);
    assert.throws(() => validateRecord(record, 'OSV-2099-9999'), { code: 'PARSE_ERROR' });
  }
});

test('multi-ecosystem corpus preserves disjoint Python branches, semver last_affected, and RubyGems package identity', async () => {
  const python = records.find(record => record.id === 'GHSA-v845-jxx5-vc9f')!;
  assert.deepEqual(python.affected?.map(entry => entry.ranges?.[0]?.events), [[{ introduced: '2.0.0' }, { fixed: '2.0.6' }], [{ introduced: '0' }, { fixed: '1.26.17' }]]);
  const lodash = records.find(record => record.id === 'GHSA-35jh-r3h4-6jhm')!;
  const client = clientFor(lodash);
  try {
    const result = await client.execute('get_fixes', { id: lodash.id, maxItems: 100 });
    const sourceEvents = lodash.affected!.flatMap((entry, affectedIndex) => (entry.ranges ?? []).flatMap((range, rangeIndex) => range.events.map((event, eventIndex) => ({ affectedIndex, rangeIndex, eventIndex, package: entry.package, rangeType: range.type, repo: range.repo ?? null, kind: Object.keys(event)[0], value: Object.values(event)[0] }))));
    assert.deepEqual(result.items, sourceEvents);
    assert.ok(result.items.some((row: any) => row.package.ecosystem === 'RubyGems' && row.kind === 'fixed' && row.value === '4.17.21'));
    assert.ok(result.items.some((row: any) => row.package.name === 'lodash.template' && row.kind === 'last_affected' && row.value === '4.5.0'));
    assert.match(result.interpretation, /last_affected is inclusive/);
  } finally { await client.close(); }
});

test('withdrawn corpus retains withdrawal and duplicate evidence across exact JSON and references', async () => {
  const record = records.find(item => item.withdrawn)!;
  const client = clientFor(record);
  try {
    const result = await client.execute('get_references', { id: record.id, maxItems: 100 });
    assert.equal(result.withdrawn, '2026-12-03T18:07:31Z');
    assert.equal(result.fetchedExternalReferences, false);
    assert.deepEqual(result.items, record.references);
    assert.match(record.summary!, /Duplicate Advisory/);
    assert.ok(record.references?.some(item => item.url.includes('GHSA-qm7q-q8h9-jg8q')));
  } finally { await client.close(); }
});

test('large Maven record and every affected entry reconstruct exactly through snapshot-bound Unicode-safe JSON windows', async () => {
  const record = records.find(item => item.id === 'GHSA-jfh8-c2jp-5v3q')!;
  const client = clientFor(record);
  try {
    let offset: number | null = 0;
    let snapshotId: string | undefined;
    let joined = '';
    do {
      const result = await client.execute('get_record', { id: record.id, contentOffset: offset, maxContentChars: 503, ...(snapshotId ? { snapshotId } : {}) });
      snapshotId = result.source.snapshotId;
      joined += result.json;
      offset = result.coverage.nextOffset;
    } while (offset !== null);
    assert.deepEqual(JSON.parse(joined), record);
    assert.ok(record.affected!.length >= 5);
    for (let affectedIndex = 0; affectedIndex < record.affected!.length; affectedIndex++) {
      joined = '';
      offset = 0;
      do {
        const result = await client.execute('get_affected', { id: record.id, affectedIndex, contentOffset: offset, maxContentChars: 503, snapshotId });
        assert.deepEqual(result.package, record.affected![affectedIndex]!.package);
        joined += result.json;
        offset = result.coverage.nextOffset;
      } while (offset !== null);
      assert.deepEqual(JSON.parse(joined), record.affected![affectedIndex]);
    }
  } finally { await client.close(); }
});

test('controlled Unicode and ordered GIT/ECOSYSTEM limits remain literal evidence without a universal fix verdict', async () => {
  // Controlled mutation of a captured record, not claims about the real package.
  const record = structuredClone(records[0]!);
  record.details = 'Zażółć gęślą jaźń — 日本語 😀 & <script>inert evidence</script>'.repeat(12);
  record.affected = [{ package: { name: 'corpus-fixture', ecosystem: 'OSS-Fuzz' }, ranges: [{ type: 'GIT', repo: 'https://example.invalid/repo.git', events: [{ introduced: '0' }, { limit: 'a'.repeat(40) }] }, { type: 'ECOSYSTEM', events: [{ introduced: '1' }, { last_affected: '2' }] }] }];
  const client = clientFor(record);
  try {
    const fixes = await client.execute('get_fixes', { id: record.id });
    assert.deepEqual(fixes.items.map((item: any) => item.kind), ['introduced', 'limit', 'introduced', 'last_affected']);
    assert.match(fixes.interpretation, /limit is not a fix/);
    let offset: number | null = 0;
    let joined = '';
    let snapshotId: string | undefined;
    do {
      const chunk = await client.execute('get_record', { id: record.id, maxContentChars: 59, contentOffset: offset, ...(snapshotId ? { snapshotId } : {}) });
      joined += chunk.json;
      offset = chunk.coverage.nextOffset;
      snapshotId = chunk.source.snapshotId;
    } while (offset !== null);
    assert.equal(JSON.parse(joined).details, record.details);
  } finally { await client.close(); }
});
