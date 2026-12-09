import { AppError, errorPayload, abortError } from './errors.js';
import { Transport, type Snapshot } from './transport.js';
import { arrayWindow, textWindow, parseSearch, parseEcosystems, parseVulnerability, parseBlog, parseArticle, validateRecord,
  type OsvRecord, type ParsedVulnerability } from './parsers.js';
import { RESEARCH_GUIDE } from './instructions.js';

type Args = Record<string, any>;
export interface PackageQuery { name?: string; ecosystem?: string; purl?: string; version?: string; pageToken?: string }
export interface BatchQuery extends PackageQuery { commit?: string }
const API = 'https://api.osv.dev/v1';
const SITE = 'https://osv.dev';
export const DOC_TOPICS: Record<string, string> = {
  overview: 'https://google.github.io/osv.dev/', api: 'https://google.github.io/osv.dev/api/',
  query: 'https://google.github.io/osv.dev/post-v1-query/', querybatch: 'https://google.github.io/osv.dev/post-v1-querybatch/',
  record: 'https://google.github.io/osv.dev/get-v1-vulns/', data: 'https://google.github.io/osv.dev/data/',
  faq: 'https://google.github.io/osv.dev/faq/', schema: 'https://ossf.github.io/osv-schema/',
};

function json(snapshot: Snapshot): any {
  try { return JSON.parse(snapshot.body); }
  catch { throw new AppError('PARSE_ERROR', 'The source returned malformed JSON.'); }
}
function object(value: unknown): value is Record<string, any> { return !!value && typeof value === 'object' && !Array.isArray(value); }
function provenance(snapshot: Snapshot) {
  return { url: snapshot.url, fetchedAt: snapshot.fetchedAt, transport: snapshot.transport, fromCache: snapshot.fromCache,
    httpStatus: snapshot.status, snapshotId: snapshot.sha256, provider: 'OSV.dev and its original advisory providers' };
}
function checkSnapshot(snapshot: Snapshot, input: Args, continuing: boolean): void {
  if (continuing && !input.snapshotId) throw new AppError('SNAPSHOT_REQUIRED', 'Continue with the snapshotId returned by the initial read.');
  if (input.snapshotId && input.snapshotId !== snapshot.sha256) throw new AppError('SNAPSHOT_CHANGED', 'The source snapshot changed. Restart at offset zero without snapshotId.');
}
export function normalizeId(input: string): string {
  let value = input.trim();
  if (/^https?:\/\//i.test(value)) {
    let url: URL;
    try { url = new URL(value); } catch { throw new AppError('INVALID_INPUT', 'Use an OSV record ID or its osv.dev vulnerability URL.'); }
    if (url.protocol !== 'https:' || url.hostname !== 'osv.dev' || url.port || url.username || url.password || url.search || url.hash
      || !/^\/vulnerability\/[^/]+\/?$/.test(url.pathname)) throw new AppError('INVALID_INPUT', 'Use an exact public osv.dev vulnerability URL.');
    try { value = decodeURIComponent(url.pathname.replace(/^\/vulnerability\//, '').replace(/\/$/, '')); }
    catch { throw new AppError('INVALID_INPUT', 'The vulnerability URL has invalid encoding.'); }
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:+-]{0,249}$/.test(value)) throw new AppError('INVALID_INPUT', 'The vulnerability identifier contains unsupported characters.');
  return value;
}
function nativeSearchUrl(input: Args): string {
  const url = new URL('/list', SITE);
  if (input.query) url.searchParams.set('q', input.query);
  if (input.ecosystem) url.searchParams.set('ecosystem', input.ecosystem);
  if (input.after) url.searchParams.set('after', input.after);
  return url.href;
}

/** OSV owns version ordering, purl decoding and Git range matching. */
export function queryBody(input: BatchQuery, allowToken = true): Record<string, unknown> {
  if (input.commit) {
    if (input.name || input.ecosystem || input.purl || input.version) throw new AppError('INVALID_INPUT', 'A commit query cannot also select a package or version.');
    if (!/^[0-9a-f]{40}$/i.test(input.commit)) throw new AppError('INVALID_INPUT', 'Use a full 40-character hexadecimal Git commit.');
    return { commit: input.commit.toLowerCase(), ...(allowToken && input.pageToken ? { page_token: input.pageToken } : {}) };
  }
  if (input.purl) {
    if (input.name || input.ecosystem) throw new AppError('INVALID_INPUT', 'Use either purl or name with ecosystem.');
    if (!/^pkg:[a-z][a-z0-9.+-]*\/.+/i.test(input.purl) || /[\x00-\x20\x7f]/.test(input.purl)) throw new AppError('INVALID_INPUT', 'Use a valid nonempty package URL beginning pkg:.');
    const versionPart = input.purl.split(/[?#]/, 1)[0]!.slice(input.purl.indexOf('/') + 1);
    if (input.version && /@[^/]+$/.test(versionPart)) throw new AppError('INVALID_INPUT', 'A versioned purl cannot also have a separate version.');
  } else if (!input.name || !input.ecosystem) throw new AppError('INVALID_INPUT', 'Supply both package name and ecosystem, or a purl.');
  return { package: input.purl ? { purl: input.purl } : { name: input.name, ecosystem: input.ecosystem },
    ...(input.version ? { version: input.version } : {}), ...(allowToken && input.pageToken ? { page_token: input.pageToken } : {}) };
}

function compact(record: OsvRecord) {
  return { id: record.id, url: SITE + '/vulnerability/' + encodeURIComponent(record.id),
    summary: (record.summary ?? '').slice(0, 500), summaryTruncated: (record.summary?.length ?? 0) > 500,
    modified: record.modified, published: record.published ?? null, withdrawn: record.withdrawn ?? null,
    aliases: (record.aliases ?? []).slice(0, 20), aliasCount: record.aliases?.length ?? 0,
    severity: (record.severity ?? []).slice(0, 10),
    packages: (record.affected ?? []).slice(0, 5).map(item => item.package ?? null),
    affectedEntryCount: record.affected?.length ?? 0, projection: 'summary; read the record for complete evidence' };
}
function parsedCompact(record: ParsedVulnerability, input: Args) {
  const details = textWindow(record.details, input.contentOffset ?? 0, input.maxContentChars ?? 12_000);
  return { id: record.id, url: record.url, summary: record.summary, details: details.text, contentCoverage: details.coverage,
    published: record.published, modified: record.modified, withdrawn: record.withdrawn,
    originalSource: record.source, importSource: record.importSource, jsonUrl: record.jsonUrl, severity: record.severity,
    aliases: record.aliases.slice(0, 20), related: record.related.slice(0, 20), upstream: record.upstream.slice(0, 20), downstream: record.downstream.slice(0, 20),
    relationshipCounts: { aliases: record.aliases.length, related: record.related.length, upstream: record.upstream.length, downstream: record.downstream.length },
    references: record.references.slice(0, 20), referenceCount: record.references.length,
    affectedPackages: record.affected.slice(0, 20).map(item => ({ package: item.package,
      ranges: item.ranges?.map(range => ({ type: range.type, repo: range.repo, eventCount: range.events.length })).slice(0, 10),
      versionCount: item.versions?.length ?? 0 })), affectedEntryCount: record.affected.length,
    projection: 'HTML detail text with bounded metadata previews. Exact typed ranges/references are available through official record tools.' };
}

export class OsvClient {
  constructor(readonly transport = new Transport()) {}

  async execute(name: string, input: Args = {}, signal?: AbortSignal): Promise<Record<string, any>> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new AppError('TIMEOUT', 'The overall tool operation exceeded its deadline.')), this.transport.config.operationTimeoutMs);
    const combined = AbortSignal.any([controller.signal, ...(signal ? [signal] : [])]);
    try { return await this.dispatch(name, input, combined); }
    finally { clearTimeout(timer); }
  }

  private async htmlRecord(idInput: string, fresh: boolean, signal: AbortSignal) {
    const requestedId = normalizeId(idInput);
    const snapshot = await this.transport.get(SITE + '/vulnerability/' + encodeURIComponent(requestedId), { fresh, signal });
    const final = new URL(snapshot.url);
    if (final.pathname === '/list') throw new AppError('NOT_FOUND', 'OSV redirected this identifier to search; no exact advisory was found.');
    const canonicalId = normalizeId(final.href);
    return { snapshot, requestedId, record: parseVulnerability(snapshot.body, snapshot.url, canonicalId) };
  }

  private async apiRecord(input: Args, signal: AbortSignal) {
    const id = normalizeId(input.id);
    const snapshot = await this.transport.get(API + '/vulns/' + encodeURIComponent(id), { fresh: input.fresh, signal });
    return { snapshot, record: validateRecord(json(snapshot), id) };
  }

  private async query(input: BatchQuery & Args, signal: AbortSignal) {
    const body = queryBody(input);
    const snapshot = await this.transport.post(API + '/query', body, { fresh: input.fresh, signal });
    const result = json(snapshot);
    if (!object(result) || Object.keys(result).some(key => !['vulns', 'next_page_token'].includes(key)) || (result.vulns !== undefined && !Array.isArray(result.vulns))
      || (result.next_page_token !== undefined && typeof result.next_page_token !== 'string')) throw new AppError('PARSE_ERROR', 'The official query response has an invalid result shape.');
    const records = (result.vulns ?? []).map((item: unknown) => validateRecord(item));
    checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
    const window = arrayWindow<OsvRecord>(records, input.itemOffset ?? 0, input.maxItems ?? 20);
    const nextPageToken = result.next_page_token || null;
    return { source: provenance(snapshot), query: body, items: window.items.map(compact),
      coverage: { ...window.coverage, upstreamPageOnly: true, nextPageToken,
        next: window.coverage.nextOffset !== null ? { itemOffset: window.coverage.nextOffset, snapshotId: snapshot.sha256 }
          : nextPageToken ? { pageToken: nextPageToken, itemOffset: 0 } : null,
        completeQuery: !input.pageToken && !window.coverage.truncated && !nextPageToken },
      interpretation: input.version || input.commit || /@/.test(input.purl ?? '')
        ? 'Official OSV matches for the supplied version/commit; zero matches is not proof of safety.'
        : 'All-version package matches on this upstream page; no installed-version verdict was requested.' };
  }

  private async batch(queries: BatchQuery[], fresh: boolean, signal: AbortSignal) {
    const bodies = queries.map(item => queryBody(item));
    const snapshot = await this.transport.post(API + '/querybatch', { queries: bodies }, { fresh, signal });
    const value = json(snapshot);
    if (!object(value) || Object.keys(value).some(key => key !== 'results') || !Array.isArray(value.results) || value.results.length !== bodies.length) throw new AppError('PARSE_ERROR', 'The official batch response did not preserve the input result count.');
    const items = value.results.map((entry: unknown, index: number) => {
      if (!object(entry) || Object.keys(entry).some(key => !['vulns', 'next_page_token'].includes(key)) || (entry.vulns !== undefined && !Array.isArray(entry.vulns))
        || (entry.next_page_token !== undefined && typeof entry.next_page_token !== 'string')) throw new AppError('PARSE_ERROR', 'An official batch item has an invalid result shape.');
      const matches = (entry.vulns ?? []).map((record: unknown) => {
        const checked = validateRecord(record);
        return { id: checked.id, modified: checked.modified, url: SITE + '/vulnerability/' + encodeURIComponent(checked.id) };
      });
      return { index, query: bodies[index], matches, nextPageToken: entry.next_page_token || null,
        completeForThisQuery: !queries[index]?.pageToken && !entry.next_page_token };
    });
    return { source: provenance(snapshot), items,
      coverage: { inputCount: bodies.length, returnedCount: items.length, completeAllQueries: items.every((item: any) => item.completeForThisQuery) },
      projection: 'Official batch IDs and modification times only. No severity, details, dependency discovery or vulnerability-free guarantee.' };
  }

  private async dispatch(name: string, input: Args, signal: AbortSignal): Promise<Record<string, any>> {
    const options = { fresh: input.fresh ?? false, signal };
    switch (name) {
      case 'source_status': return { name: 'osvdev-mcp', version: '1.0.0', networkChecked: false, ...this.transport.status() };
      case 'research_guide': return { guide: RESEARCH_GUIDE };
      case 'clear_cache': return { removed: this.transport.clearCache(), scope: 'this process memory only' };
      case 'prepare_access': return await this.transport.prepareAccess(signal);
      case 'osv_status': {
        const snapshot = await this.transport.get(SITE + '/list', { fresh: true, signal });
        const parsed = parseSearch(snapshot.body, snapshot.url);
        return { source: provenance(snapshot), available: true, sample: parsed.items[0] ?? null,
          scope: 'Verified native listing only; API, record and helper routes have independent behavior.' };
      }
      case 'search_vulnerabilities': {
        const snapshot = await this.transport.get(nativeSearchUrl(input), options);
        const parsed = parseSearch(snapshot.body, snapshot.url);
        checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
        const window = arrayWindow(parsed.items, input.itemOffset ?? 0, input.maxItems ?? 16);
        const after = parsed.nextUrl ? new URL(parsed.nextUrl).searchParams.get('after') : null;
        return { source: provenance(snapshot), query: input.query ?? '', ecosystem: input.ecosystem ?? null, ...window,
          pagination: { after: input.after ?? null, nextUrl: parsed.nextUrl, nextAfter: after,
            next: window.coverage.nextOffset !== null ? { itemOffset: window.coverage.nextOffset, snapshotId: snapshot.sha256 }
              : after ? { after, itemOffset: 0 } : null },
          semantics: 'Native indexed metadata search, not full text. Published descending. Rows have upstream-truncated summaries/package previews. Fix available can mean fixed or limit in any range.',
          completeDatabase: false };
      }
      case 'suggest_queries': {
        const snapshot = await this.transport.get(SITE + '/api/search_suggestions?' + new URLSearchParams({ q: input.query }), options);
        const value = json(snapshot);
        if (!object(value) || !Array.isArray(value.suggestions) || !value.suggestions.every((item: unknown) => typeof item === 'string')) throw new AppError('PARSE_ERROR', 'The website returned an invalid search suggestion response.');
        return { source: provenance(snapshot), query: input.query, suggestions: value.suggestions.slice(0, 10),
          coverage: { returned: Math.min(10, value.suggestions.length), totalReceived: value.suggestions.length }, interpretation: 'Search hints, not vulnerability findings.' };
      }
      case 'list_ecosystems': {
        const home = await this.transport.get(SITE + '/', options);
        const list = await this.transport.get(SITE + '/list', options);
        const counts = new Map(parseEcosystems(home.body).map(item => [item.name, item]));
        for (const item of parseEcosystems(list.body)) if (!counts.has(item.name)) counts.set(item.name, item);
        const items = [...counts.values()].filter(item => !input.query || item.name.toLowerCase().includes(input.query.toLowerCase()));
        return { sources: [provenance(home), provenance(list)], items, coverage: { totalReturned: items.length, filterOptionsReceived: counts.size },
          semantics: 'Homepage global counts plus native filter options. Counts may omit ecosystem variants and do not count distinct vulnerabilities across ecosystems.' };
      }
      case 'get_vulnerability': {
        const { record, snapshot, requestedId } = await this.htmlRecord(input.id, input.fresh, signal);
        checkSnapshot(snapshot, input, (input.contentOffset ?? 0) > 0);
        return { source: provenance(snapshot), requestedId, canonicalId: record.id, ...parsedCompact(record, input) };
      }
      case 'get_record': {
        const { record, snapshot } = await this.apiRecord(input, signal);
        checkSnapshot(snapshot, input, (input.contentOffset ?? 0) > 0);
        const window = textWindow(JSON.stringify(record, null, 2), input.contentOffset ?? 0, input.maxContentChars ?? 16_000);
        return { source: provenance(snapshot), id: record.id, encoding: 'OSV JSON; concatenate slices before parsing', json: window.text, coverage: window.coverage };
      }
      case 'read_vulnerabilities': {
        const items: Record<string, any>[] = [];
        let stopped = false;
        let processed = 0;
        for (const id of input.ids as string[]) {
          try {
            if (signal.aborted) throw abortError(signal);
            const result = await this.htmlRecord(id, input.fresh, signal);
            items.push({ source: provenance(result.snapshot), requestedId: result.requestedId, ...parsedCompact(result.record, { maxContentChars: input.maxContentChars ?? 4000 }) });
            processed++;
          } catch (error) {
            items.push({ requestedId: id, ...errorPayload(error) }); processed++;
            const code = error instanceof AppError ? error.code : '';
            if (['RATE_LIMITED', 'CHALLENGE_REQUIRED', 'ACCESS_DENIED', 'TIMEOUT', 'CANCELLED', 'SOLVER_FAILED', 'SOLVER_UNAVAILABLE', 'TRANSPORT_CLOSED'].includes(code) || signal.aborted) { stopped = true; break; }
          }
        }
        return { items, coverage: { requested: input.ids.length, processed, stopped, unvisited: input.ids.slice(processed), atomicSnapshot: false } };
      }
      case 'get_affected': {
        const { record, snapshot } = await this.apiRecord(input, signal);
        checkSnapshot(snapshot, input, (input.contentOffset ?? 0) > 0);
        const index = input.affectedIndex ?? 0;
        const entry = record.affected?.[index];
        if (!entry) throw new AppError('INDEX_OUT_OF_RANGE', 'No affected entry exists at this index.', { totalAffected: record.affected?.length ?? 0 });
        const window = textWindow(JSON.stringify(entry, null, 2), input.contentOffset ?? 0, input.maxContentChars ?? 16_000);
        return { source: provenance(snapshot), id: record.id, affectedIndex: index, totalAffected: record.affected?.length ?? 0,
          package: entry.package ?? null, withdrawn: record.withdrawn ?? null, json: window.text, coverage: window.coverage,
          encoding: 'Exact affected entry JSON, including all range types, events, versions and ecosystem/database fields; concatenate slices before parsing.' };
      }
      case 'get_references': {
        const { record, snapshot } = await this.apiRecord(input, signal);
        checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
        const items = (record.references ?? []).filter(item => !input.type || item.type === input.type);
        return { source: provenance(snapshot), id: record.id, withdrawn: record.withdrawn ?? null,
          ...arrayWindow(items, input.itemOffset ?? 0, input.maxItems ?? 30), fetchedExternalReferences: false };
      }
      case 'get_relations': {
        const { record, snapshot, requestedId } = await this.htmlRecord(input.id, input.fresh, signal);
        checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
        const types = input.relation === 'all' || !input.relation ? ['aliases', 'related', 'upstream', 'downstream'] as const : [input.relation];
        const items = types.flatMap((type: 'aliases' | 'related' | 'upstream' | 'downstream') => record[type].map(id => ({ relation: type, id, url: SITE + '/vulnerability/' + encodeURIComponent(id) })));
        return { source: provenance(snapshot), requestedId, canonicalId: record.id,
          ...arrayWindow(items, input.itemOffset ?? 0, input.maxItems ?? 30), completeness: 'Relationships displayed on this HTML snapshot; not an expanded graph.' };
      }
      case 'get_fixes': {
        const { record, snapshot } = await this.apiRecord(input, signal);
        checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
        const rows = (record.affected ?? []).flatMap((entry, affectedIndex) => {
          if (input.packageName && entry.package?.name !== input.packageName) return [];
          if (input.ecosystem && entry.package?.ecosystem !== input.ecosystem) return [];
          return (entry.ranges ?? []).flatMap((range, rangeIndex) => range.events.flatMap((event, eventIndex) => {
            const [kind, value] = Object.entries(event)[0] ?? [];
            return kind ? [{ affectedIndex, rangeIndex, eventIndex, package: entry.package ?? null, rangeType: range.type, repo: range.repo ?? null, kind, value }] : [];
          }));
        });
        return { source: provenance(snapshot), id: record.id, withdrawn: record.withdrawn ?? null,
          ...arrayWindow(rows, input.itemOffset ?? 0, input.maxItems ?? 50),
          interpretation: 'Source range boundaries in original event order. fixed closes one range; limit is not a fix; last_affected is inclusive. No universal safe-version or upgrade verdict.' };
      }
      case 'query_package': return this.query(input, signal);
      case 'query_commit': return this.query(input, signal);
      case 'query_batch': return this.batch(input.queries, input.fresh, signal);
      case 'compare_versions': {
        const queries = (input.versions as string[]).map(version => ({ name: input.name, ecosystem: input.ecosystem, purl: input.purl, version }));
        const result = await this.batch(queries, input.fresh, signal);
        return { ...result, versions: input.versions, interpretation: 'Independent exact upstream queries in input order. Counts can overlap aliases. Missing matches do not establish safety. Follow any per-item token with query_package.' };
      }
      case 'list_blog': {
        const snapshot = await this.transport.get(SITE + '/blog/', options);
        const result = parseBlog(snapshot.body, snapshot.url);
        checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
        const window = arrayWindow(result.items, input.itemOffset ?? 0, input.maxItems ?? 10);
        return { source: provenance(snapshot), ...window, upstreamNextUrl: result.nextUrl,
          semantics: 'Native published article listing; summaries are previews, dates are original dates where displayed.' };
      }
      case 'read_blog_post': {
        let url: URL;
        try { url = new URL(input.url, SITE); } catch { throw new AppError('INVALID_URL', 'Use a native osv.dev/blog/posts/ article URL.'); }
        if (url.origin !== SITE || !url.pathname.startsWith('/blog/posts/') || url.search || url.hash || url.username || url.password) throw new AppError('INVALID_URL', 'Use a native osv.dev/blog/posts/ article URL.');
        const snapshot = await this.transport.get(url.href, options);
        return this.articleResult(snapshot, input);
      }
      case 'read_documentation': {
        let url: URL;
        try { url = input.url ? new URL(input.url) : new URL(DOC_TOPICS[input.topic ?? 'overview']!); }
        catch { throw new AppError('INVALID_URL', 'Use an official OSV documentation or OSV schema URL.'); }
        if (!((url.hostname === 'google.github.io' && url.pathname.startsWith('/osv.dev/'))
          || (url.hostname === 'ossf.github.io' && url.pathname.startsWith('/osv-schema/')))) throw new AppError('INVALID_URL', 'Use official OSV documentation or OSV schema URLs.');
        // Fragments identify sections in returned source links, but are not sent to HTTP.
        const requestedAnchor = url.hash || null; url.hash = '';
        const snapshot = await this.transport.get(url.href, options);
        return { ...this.articleResult(snapshot, input), requestedAnchor, availableTopics: Object.keys(DOC_TOPICS) };
      }
      case 'search_documentation': {
        const snapshot = await this.transport.get('https://google.github.io/osv.dev/assets/js/search-data.json', options);
        const index = json(snapshot);
        if (!object(index) || !Object.keys(index).length) throw new AppError('PARSE_ERROR', 'The official documentation search index is missing.');
        const terms: string[] = input.query.toLowerCase().split(/\s+/u).filter(Boolean);
        const items = Object.values(index).map((entry: unknown) => {
          if (!object(entry) || typeof entry.title !== 'string' || typeof entry.content !== 'string' || typeof entry.url !== 'string') throw new AppError('PARSE_ERROR', 'The official documentation search index changed shape.');
          const url = new URL(entry.url, 'https://google.github.io/osv.dev/');
          if (url.origin !== 'https://google.github.io' || !url.pathname.startsWith('/osv.dev/')) throw new AppError('PARSE_ERROR', 'The documentation index contains a non-OSV page.');
          const haystack = (entry.title + ' ' + entry.content).toLowerCase();
          const matches = terms.map(term => haystack.includes(term));
          const matched = input.match === 'any' ? matches.some(Boolean) : matches.every(Boolean);
          const position = Math.max(0, entry.content.toLowerCase().indexOf(terms[0] ?? '') - 100);
          return { title: entry.title, url: url.href, excerpt: entry.content.slice(position, position + (input.maxExcerptChars ?? 1000)), matched,
            score: terms.reduce((score, term) => score + (entry.title.toLowerCase().includes(term) ? 5 : 0) + (entry.content.toLowerCase().includes(term) ? 1 : 0), 0) };
        }).filter(item => item.matched).sort((a, b) => b.score - a.score || a.url.localeCompare(b.url))
          .map(({ matched, score, ...item }) => item);
        checkSnapshot(snapshot, input, (input.itemOffset ?? 0) > 0);
        return { source: provenance(snapshot), query: input.query, ...arrayWindow(items, input.itemOffset ?? 0, input.maxItems ?? 10),
          coverageScope: { indexedSections: Object.keys(index).length, matchesTitlesAndContent: true, linkedPagesSearched: false, schemaSiteSearched: false },
          semantics: 'Local all/any term matching over the official published documentation search index. Read decisive HTML pages separately.' };
      }
      default: throw new AppError('UNKNOWN_TOOL', 'No tool with that name is registered.');
    }
  }

  private articleResult(snapshot: Snapshot, input: Args) {
    const article = parseArticle(snapshot.body, snapshot.url);
    checkSnapshot(snapshot, input, (input.contentOffset ?? 0) > 0 || (input.linkOffset ?? 0) > 0);
    const window = textWindow(article.body, input.contentOffset ?? 0, input.maxContentChars ?? 12_000);
    const links = arrayWindow(article.links, input.linkOffset ?? 0, input.maxLinks ?? 20);
    return { source: provenance(snapshot), title: article.title, published: article.published, body: window.text,
      contentCoverage: window.coverage, links: links.items, linkCoverage: links.coverage };
  }

  async close(): Promise<void> { await this.transport.close(); }
}
