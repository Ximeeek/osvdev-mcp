import { load, type CheerioAPI, type Cheerio } from 'cheerio';
import type { AnyNode } from 'domhandler';
import TurndownService from 'turndown';
import { AppError } from './errors.js';

export interface OsvRange {
  type: string;
  repo?: string;
  events: Array<Record<string, string>>;
  [key: string]: any;
}

export interface OsvAffected {
  package?: { name?: string; ecosystem?: string; purl?: string; [key: string]: any };
  ranges?: OsvRange[];
  versions?: string[];
  severity?: Array<{ type: string; score: string }>;
  database_specific?: Record<string, any>;
  ecosystem_specific?: Record<string, any>;
  [key: string]: any;
}

export interface OsvRecord {
  id: string;
  modified: string;
  published?: string;
  withdrawn?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  related?: string[];
  upstream?: string[];
  references?: Array<{ type: string; url: string }>;
  severity?: Array<{ type: string; score: string }>;
  affected?: OsvAffected[];
  [key: string]: any;
}

export interface SearchItem {
  id: string;
  url: string;
  packages: string[];
  summary: string;
  published: string | null;
  attributes: string[];
}

export interface ParsedVulnerability {
  id: string;
  url: string;
  summary: string;
  details: string;
  aliases: string[];
  related: string[];
  upstream: string[];
  downstream: string[];
  published: string | null;
  modified: string | null;
  withdrawn: string | null;
  source: string | null;
  importSource: string | null;
  jsonUrl: string | null;
  severity: Array<{ type: string | null; score: string | null; text: string }>;
  references: Array<{ url: string; type?: string }>;
  affected: OsvAffected[];
  databaseSpecific: unknown;
}

const clean = (value: string): string => value.replace(/\s+/gu, ' ').trim();
const object = (value: unknown): value is Record<string, any> => !!value && typeof value === 'object' && !Array.isArray(value);
const validId = (value: string): boolean => /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,249}$/u.test(value);
function fail(message: string): never { throw new AppError('PARSE_ERROR', message); }
const date = (value: string): string | null => /^\d{4}-\d{2}-\d{2}T/u.test(value) && Number.isFinite(Date.parse(value)) ? value : null;

function publicLink(value: string | undefined, base: string): string | null {
  if (!value) return null;
  try {
    const url = new URL(value, base);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) return null;
    return url.href;
  } catch { return null; }
}

function matchesVulnerabilityUrl(href: string | null, id: string): href is string {
  if (!href) return false;
  const url = new URL(href);
  if (url.origin !== 'https://osv.dev') return false;
  let pathname: string;
  try { pathname = decodeURIComponent(url.pathname); }
  catch { return fail('A vulnerability source URL contained malformed path encoding.'); }
  return pathname === '/vulnerability/' + id;
}

function assertDocument(html: string): CheerioAPI {
  const $ = load(html);
  const title = clean($('title').text()).toLowerCase();
  if (title === 'just a moment...' || title.includes('attention required') || $('#challenge-running, #challenge-form, script[src*="/cdn-cgi/challenge-platform/"]').length) {
    fail('The source returned an unresolved verification document.');
  }
  return $;
}

function markdown($: CheerioAPI, selection: Cheerio<AnyNode>, base: string): string {
  const content = selection.clone();
  content.find('script, style, iframe, object, embed, form, nav, input, button, svg, .anchor-heading').remove();
  content.find('a[href]').each((_, element) => {
    const link = $(element);
    const href = publicLink(link.attr('href'), base);
    if (href) link.attr('href', href); else link.replaceWith(link.text());
  });
  content.find('img').each((_, element) => {
    const image = $(element);
    image.replaceWith(image.attr('alt') ?? '');
  });
  const converter = new TurndownService({ headingStyle: 'atx', codeBlockStyle: 'fenced', bulletListMarker: '-' });
  return converter.turndown(content.html() ?? '').trim();
}

function definition($: CheerioAPI, dl: Cheerio<AnyNode>, label: string): Cheerio<AnyNode> {
  const dt = dl.children('dt').filter((_, element) => clean($(element).text()).toLowerCase() === label.toLowerCase()).first();
  return dt.next('dd');
}

function nextSearchUrl(href: string | undefined, input: string): string | null {
  if (!href) return null;
  let current: URL;
  let next: URL;
  try { current = new URL(input); next = new URL(href, current); }
  catch { return fail('The search page contains an invalid continuation URL.'); }
  if (next.origin !== 'https://osv.dev' || next.pathname !== '/list' || next.username || next.password || next.hash) {
    fail('The search continuation left the native OSV list route.');
  }
  const allowed = new Set(['q', 'ecosystem', 'after']);
  for (const key of next.searchParams.keys()) {
    if (!allowed.has(key) || next.searchParams.getAll(key).length !== 1) fail('The search continuation contains unsupported parameters.');
  }
  for (const key of ['q', 'ecosystem']) {
    if ((current.searchParams.get(key) ?? '') !== (next.searchParams.get(key) ?? '')) fail('The search continuation changed its query filters.');
  }
  const after = next.searchParams.get('after');
  if (!after || after.length > 2048 || /[\u0000-\u001f\u007f]/u.test(after) || after === current.searchParams.get('after')) {
    fail('The search continuation contains an invalid or repeated cursor.');
  }
  return next.href;
}

export function parseSearch(html: string, url: string): { items: SearchItem[]; nextUrl: string | null; empty: boolean } {
  const $ = assertDocument(html);
  const scope = $('.vuln-table-rows').length ? $('.vuln-table-rows').first() : $('turbo-frame[id^="vulnerability-table-page"]').first();
  if (!scope.length) fail('The source did not contain the native vulnerability table.');
  const items: SearchItem[] = [];
  const seen = new Set<string>();
  scope.find('.vuln-table-row.mdc-data-table__row').each((_, element) => {
    const row = $(element);
    const anchor = row.find('a[href^="/vulnerability/"]').first();
    const id = clean(anchor.text());
    const href = publicLink(anchor.attr('href'), url);
    if (!validId(id) || !matchesVulnerabilityUrl(href, id)) {
      fail('A vulnerability row omitted or mismatched its source identifier.');
    }
    if (seen.has(id)) fail('The native vulnerability page repeated an identifier.');
    seen.add(id);
    const published = row.find('[title]').map((_, item) => date($(item).attr('title') ?? '')).get().find(Boolean) ?? null;
    items.push({ id, url: href, packages: row.find('.packages li').map((_, item) => clean($(item).text())).get(),
      summary: clean(row.find('.vuln-summary').text()), published,
      attributes: row.find('.tags .tag').map((_, item) => clean($(item).text())).get() });
  });
  const empty = scope.find('.no-results').length > 0 && /No results/iu.test(scope.find('.no-results').text());
  if (!items.length && !empty) fail('The vulnerability table contained neither rows nor an explicit no-results message.');
  if (items.length && empty) fail('The vulnerability table reported conflicting result states.');
  const nextAnchor = scope.find('a.next-page-button').first();
  const nextUrl = nextSearchUrl(nextAnchor.attr('href'), url);
  if (empty && nextUrl) fail('An empty vulnerability result contained an unexpected continuation.');
  return { items, nextUrl, empty };
}

export function parseEcosystems(html: string): Array<{ name: string; count: number | null; url: string }> {
  const $ = assertDocument(html);
  const entries = new Map<string, { name: string; count: number | null; url: string }>();
  $('.ecosystem-counts > dt').each((_, element) => {
    const name = clean($(element).text());
    const dd = $(element).next('dd');
    const displayed = clean(dd.find('.ecosystem-count').clone().children().remove().end().text());
    const count = /^\d[\d,]*$/u.test(displayed) ? Number(displayed.replaceAll(',', '')) : null;
    const href = publicLink(dd.find('a[href]').first().attr('href'), 'https://osv.dev/');
    if (!name || !href || new URL(href).origin !== 'https://osv.dev' || new URL(href).pathname !== '/list' || new URL(href).searchParams.get('ecosystem') !== name) {
      fail('An ecosystem count omitted or mismatched its native filter.');
    }
    entries.set(name, { name, count, url: href });
  });
  $('input[name="ecosystem"][value]').each((_, element) => {
    const name = $(element).attr('value') ?? '';
    if (name && !entries.has(name)) entries.set(name, { name, count: null, url: 'https://osv.dev/list?' + new URLSearchParams({ ecosystem: name }) });
  });
  if (!entries.size) fail('The source did not contain native ecosystem counts or filter options.');
  return [...entries.values()];
}

function parseSpecific($: CheerioAPI, selection: Cheerio<AnyNode>): unknown {
  if (!selection.length) return undefined;
  const sections = selection.find('.database-specific-section');
  if (sections.length) {
    const output = new Map<string, unknown>();
    sections.each((_, section) => {
      const key = clean($(section).find('.database-specific-header').first().text());
      const content = $(section).find('pre.specific').first().text();
      if (!key) fail('A database-specific source section omitted its key.');
      try { output.set(key, JSON.parse(content)); } catch { fail('A database-specific source section contained malformed JSON.'); }
    });
    return Object.fromEntries(output);
  }
  const pre = selection.find('pre.specific').first();
  if (!pre.length) return undefined;
  try { return JSON.parse(pre.text()); } catch { return fail('A source-specific advisory section contained malformed JSON.'); }
}

function parseAffected($: CheerioAPI): OsvAffected[] {
  const affected: OsvAffected[] = [];
  function packageCard(card: Cheerio<AnyNode>, ecosystem: string, name: string): void {
    const entry: OsvAffected = { package: { name, ecosystem }, ranges: [], versions: [] };
    card.find('.vulnerability-package-subsection').each((_, section) => {
      const block = $(section);
      const label = clean(block.children('h3').text()).toLowerCase();
      if (label === 'package') {
        const dl = block.find('dl').first();
        const sourceName = clean(definition($, dl, 'Name').text());
        if (sourceName) entry.package!.name = sourceName;
        const purl = clean(definition($, dl, 'Purl').text());
        if (purl) entry.package!.purl = purl;
      } else if (label === 'affected ranges') {
        block.find('dl').each((_, rangeElement) => {
          const dl = $(rangeElement);
          const type = clean(definition($, dl, 'Type').text());
          if (!type) return;
          const range: OsvRange = { type, events: [] };
          const repo = clean(definition($, dl, 'Repo').text());
          if (repo) range.repo = repo;
          definition($, dl, 'Events').find('.events').each((_, eventsElement) => {
            $(eventsElement).children('.version-value').each((_, valueElement) => {
              const value = $(valueElement).clone();
              value.find('.tooltiptext').remove();
              const key = clean($(valueElement).prev().text()).toLowerCase().replaceAll(' ', '_');
              const text = clean(value.text());
              if (!['introduced', 'fixed', 'last_affected', 'limit'].includes(key) || !text) fail('An affected range event could not be read without loss.');
              range.events.push({ [key]: text });
            });
          });
          if (!range.events.length) fail('An affected range omitted its events.');
          entry.ranges!.push(range);
        });
      } else if (label === 'affected versions') {
        entry.versions!.push(...block.find('.version').map((_, version) => clean($(version).text())).get());
      } else if (label === 'database specific' || label === 'ecosystem specific') {
        const specific = parseSpecific($, block);
        if (specific !== undefined) {
          if (!object(specific)) fail('A package-specific source section was not a JSON object.');
          entry[label === 'database specific' ? 'database_specific' : 'ecosystem_specific'] = specific;
        }
      }
    });
    if (!entry.package?.name || !entry.package.ecosystem) fail('An affected package omitted its name or ecosystem.');
    affected.push(entry);
  }
  const accordions = $('.vulnerability-packages .package-accordion');
  if (accordions.length) {
    accordions.each((_, element) => {
      const accordion = $(element);
      const ecosystem = clean(accordion.closest('.ecosystem-accordion').children('.package-header').find('.vuln-ecosystem').text());
      packageCard(accordion.find('.package-details-card').first(), ecosystem, clean(accordion.children('.package-name-title').text()));
    });
  } else {
    $('osv-tabs.vulnerability-packages').each((_, element) => {
      const tabs = $(element);
      tabs.children('.package-header').each((_, headerElement) => {
        const header = $(headerElement);
        const card = header.next('.mdc-layout-grid');
        if (!card.length) fail('An affected package header omitted its details card.');
        packageCard(card, clean(header.find('.vuln-ecosystem').text()), clean(header.find('.vuln-name').text()));
      });
    });
  }
  if (!affected.length && $('.vulnerability-package-subsection').length) fail('The affected package layout changed and could not be read.');
  return affected;
}

export function parseVulnerability(html: string, url: string, expectedId: string): ParsedVulnerability {
  const $ = assertDocument(html);
  const id = clean($('.vulnerability-title h1').first().text());
  if (!validId(id) || id !== expectedId) fail('The advisory page did not contain the requested source identifier.');
  const dl = $('dl.vulnerability-details').first();
  if (!dl.length) fail('The source did not contain advisory metadata.');
  const section = (name: string) => definition($, dl, name);
  const linkedIds = (name: string) => section(name).find('a[href*="/vulnerability/"]').map((_, element) => {
    const identifier = clean($(element).text());
    const href = publicLink($(element).attr('href'), url);
    if (!validId(identifier) || !matchesVulnerabilityUrl(href, identifier)) fail('An advisory relationship mismatched its source identifier.');
    return identifier;
  }).get();
  const source = (name: string) => publicLink(section(name).find('a[href]').first().attr('href'), url);
  const publishedText = clean(section('Published').text());
  const modifiedText = clean(section('Modified').text());
  const withdrawnText = clean(section('Withdrawn').text());
  if (!modifiedText || !date(modifiedText)) fail('The advisory page omitted its modification timestamp.');
  if (publishedText && !date(publishedText)) fail('The advisory publication timestamp was malformed.');
  if (withdrawnText && !date(withdrawnText)) fail('The advisory withdrawal timestamp was malformed.');
  if (withdrawnText && !date(withdrawnText)) fail('The advisory withdrawal timestamp was malformed.');
  const severity: ParsedVulnerability['severity'] = [];
  section('Severity').find('li').each((_, element) => {
    const content = $(element).clone();
    content.find('a').remove();
    const text = clean(content.text());
    const vector = /\b(CVSS_V[234])\s*-\s*(CVSS:[^\s]+)/u.exec(text);
    severity.push({ type: vector?.[1] ?? null, score: vector?.[2] ?? null, text });
  });
  const references = section('References').find('a[href]').map((_, element) => ({ url: publicLink($(element).attr('href'), url) })).get()
    .filter((item): item is { url: string } => item.url !== null);
  return { id, url, summary: clean(section('Summary').text()), details: markdown($, section('Details'), url),
    aliases: linkedIds('Aliases'), related: linkedIds('Related'), upstream: linkedIds('Upstream'), downstream: linkedIds('Downstream'),
    published: date(publishedText), modified: date(modifiedText), withdrawn: withdrawnText ? date(withdrawnText) : null,
    source: source('Source'), importSource: source('Import Source'), jsonUrl: source('JSON Data'),
    severity, references, affected: parseAffected($), databaseSpecific: parseSpecific($, section('Database specific')) ?? null };
}

export function validateRecord(value: unknown, expectedId?: string): OsvRecord {
  if (!object(value) || typeof value.id !== 'string' || !validId(value.id) || typeof value.modified !== 'string' || !date(value.modified)) {
    fail('The official OSV response was not a vulnerability record with an ID and modification timestamp.');
  }
  if (expectedId && value.id !== expectedId) fail('The official OSV response returned a different vulnerability identifier.');
  for (const key of ['published', 'withdrawn']) if (value[key] !== undefined && (typeof value[key] !== 'string' || !date(value[key]))) fail('An official OSV record timestamp was malformed.');
  for (const key of ['summary', 'details', 'schema_version']) if (value[key] !== undefined && typeof value[key] !== 'string') fail('An official OSV record text field was malformed.');
  for (const key of ['aliases', 'related', 'upstream']) if (value[key] !== undefined && (!Array.isArray(value[key]) || !value[key].every((item: unknown) => typeof item === 'string' && validId(item)))) fail('An official OSV record identifier list was malformed.');
  function checkSeverity(severity: unknown): void {
    if (severity !== undefined && (!Array.isArray(severity) || !severity.every(item => object(item) && typeof item.type === 'string' && typeof item.score === 'string'))) fail('An official OSV severity list was malformed.');
  }
  checkSeverity(value.severity);
  if (value.references !== undefined && (!Array.isArray(value.references) || !value.references.every((item: unknown) => object(item) && typeof item.type === 'string' && typeof item.url === 'string'))) fail('An official OSV reference list was malformed.');
  if (value.affected !== undefined) {
    if (!Array.isArray(value.affected)) fail('An official OSV affected-package list was malformed.');
    for (const affected of value.affected) {
      if (!object(affected)) fail('An official OSV affected package was malformed.');
      if (affected.package !== undefined) {
        if (!object(affected.package)) fail('An official OSV package identifier was malformed.');
        for (const key of ['name', 'ecosystem', 'purl']) if (affected.package[key] !== undefined && typeof affected.package[key] !== 'string') fail('An official OSV package identifier was malformed.');
      }
      if (affected.versions !== undefined && (!Array.isArray(affected.versions) || !affected.versions.every((item: unknown) => typeof item === 'string'))) fail('An official OSV affected-version list was malformed.');
      checkSeverity(affected.severity);
      if (affected.ranges !== undefined) {
        if (!Array.isArray(affected.ranges)) fail('An official OSV range list was malformed.');
        for (const range of affected.ranges) {
          if (!object(range) || typeof range.type !== 'string' || !Array.isArray(range.events) || (range.repo !== undefined && typeof range.repo !== 'string')) fail('An official OSV range was malformed.');
          for (const event of range.events) {
            if (!object(event) || Object.keys(event).length !== 1 || !Object.entries(event).every(([key, item]) => ['introduced', 'fixed', 'last_affected', 'limit'].includes(key) && typeof item === 'string')) fail('An official OSV range event was malformed.');
          }
        }
      }
    }
  }
  return value as OsvRecord;
}

export function textWindow(value: string, offset: number, maxChars: number): { text: string; coverage: { totalChars: number; offset: number; nextOffset: number | null; truncated: boolean } } {
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(maxChars) || maxChars < 1) throw new AppError('INVALID_ARGUMENT', 'Text offsets must be nonnegative integers and character limits must be positive integers.');
  let start = Math.min(offset, value.length);
  if (start > 0 && /[\uDC00-\uDFFF]/u.test(value[start] ?? '') && /[\uD800-\uDBFF]/u.test(value[start - 1] ?? '')) start--;
  let end = Math.min(value.length, start + maxChars);
  if (end < value.length && /[\uD800-\uDBFF]/u.test(value[end - 1] ?? '') && /[\uDC00-\uDFFF]/u.test(value[end] ?? '')) end = end - 1 > start ? end - 1 : end + 1;
  return { text: value.slice(start, end), coverage: { totalChars: value.length, offset: start, nextOffset: end < value.length ? end : null, truncated: start > 0 || end < value.length } };
}

export function arrayWindow<T>(items: T[], offset: number, maxItems: number): { items: T[]; coverage: { totalItems: number; offset: number; nextOffset: number | null; truncated: boolean } } {
  if (!Number.isInteger(offset) || offset < 0 || !Number.isInteger(maxItems) || maxItems < 1) throw new AppError('INVALID_ARGUMENT', 'Item offsets must be nonnegative integers and item limits must be positive integers.');
  const start = Math.min(offset, items.length);
  const end = Math.min(items.length, start + maxItems);
  return { items: items.slice(start, end), coverage: { totalItems: items.length, offset: start, nextOffset: end < items.length ? end : null, truncated: start > 0 || end < items.length } };
}

function blogDate(value: string): string | null {
  const match = /\bon\s+([A-Z][a-z]{2}\s+\d{1,2},\s+\d{4})\s*$/u.exec(clean(value));
  if (!match) return null;
  const timestamp = Date.parse(match[1]! + ' 00:00:00 UTC');
  return Number.isFinite(timestamp) ? new Date(timestamp).toISOString().slice(0, 10) : null;
}

export function parseBlog(html: string, url: string): { items: Array<{ title: string; url: string; published: string | null; summary: string }>; nextUrl: string | null } {
  const $ = assertDocument(html);
  if (!$('.blog-page .posts').length) fail('The source did not contain the native OSV blog listing.');
  const items = $('.blog-entry').map((_, element) => {
    const entry = $(element);
    const title = clean(entry.find('.entry-title').text());
    const href = publicLink(entry.find('.entry-title').attr('href'), url);
    if (!title || !href || new URL(href).origin !== 'https://osv.dev' || !new URL(href).pathname.startsWith('/blog/posts/')) fail('An OSV blog entry omitted its title or native source URL.');
    const summary = entry.find('.summary').clone();
    summary.find('.read-more').parent().remove();
    return { title, url: href, published: blogDate(entry.find('.author').text()), summary: markdown($, summary, url) };
  }).get();
  if (!items.length) fail('The OSV blog listing contained no readable entries.');
  const nextAnchor = $('a[rel="next"], .pagination a.next').first();
  const nextUrl = publicLink(nextAnchor.attr('href'), url);
  if (nextUrl && (new URL(nextUrl).origin !== 'https://osv.dev' || !new URL(nextUrl).pathname.startsWith('/blog'))) fail('The OSV blog continuation left the native blog route.');
  return { items, nextUrl };
}

export function parseArticle(html: string, url: string): { title: string; body: string; links: Array<{ text: string; url: string }>; published: string | null } {
  const $ = assertDocument(html);
  const blog = $('.blog-post-page .post').first();
  const content = blog.length ? blog.children('.content').first() : $('#main-content main, .md-content__inner, main article, article').first();
  const title = clean((blog.length ? blog.find('h1').first() : content.find('h1').first()).text());
  if (!content.length || !title || !clean(content.text())) fail('The source did not contain a readable OSV article or documentation page.');
  const links = content.find('a[href]').map((_, element) => ({ text: clean($(element).text()), url: publicLink($(element).attr('href'), url) })).get()
    .filter((item): item is { text: string; url: string } => item.url !== null);
  return { title, body: markdown($, content, url), links, published: blog.length ? blogDate(blog.find('.author').first().text()) : null };
}
