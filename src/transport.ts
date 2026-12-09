import { createHash } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { readConfig, type Config } from './config.js';
import { AppError, abortError } from './errors.js';
import { SolverManager } from './solver-manager.js';

export { abortError } from './errors.js';
export const MAX_BODY_BYTES = 8 * 1024 * 1024;
const MAX_CACHE_BYTES = 32 * 1024 * 1024;
const MAX_PENDING = 32;
const MAX_REDIRECTS = 5;

export interface Snapshot {
  url: string;
  body: string;
  fetchedAt: string;
  fromCache: boolean;
  transport: 'http_html' | 'official_api' | 'website_json' | 'solver_html';
  status: number | null;
  contentType: string;
  sha256: string;
}
export interface ReadOptions { fresh?: boolean; signal?: AbortSignal }
type CacheEntry = { value: Snapshot; expires: number; bytes: number };
type Job = { signal: AbortSignal; deadline: number };

function validParameters(url: URL, limits: Record<string, number>): boolean {
  const keys = new Set<string>();
  for (const [key, value] of url.searchParams) {
    if (!Object.hasOwn(limits, key) || keys.has(key) || value.length > limits[key]! || /[\x00-\x1f\x7f]/.test(value)) return false;
    keys.add(key);
  }
  return true;
}

function isWebsiteJson(url: URL): boolean {
  return (url.hostname === 'osv.dev' && url.pathname === '/api/search_suggestions')
    || (url.hostname === 'google.github.io' && url.pathname === '/osv.dev/assets/js/search-data.json');
}

export function validateSourceUrl(input: string): URL {
  let url: URL;
  try { url = new URL(input); }
  catch { throw new AppError('INVALID_URL', 'Use a supported absolute HTTPS OSV.dev source URL.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || (url.port && url.port !== '443')) {
    throw new AppError('INVALID_URL', 'Only supported public HTTPS source URLs are accepted.');
  }
  let decoded: string;
  try { decoded = decodeURIComponent(url.pathname); }
  catch { throw new AppError('INVALID_URL', 'The source URL has invalid path encoding.'); }
  if (/[\x00-\x20\\]/.test(decoded) || /%2f|%5c|%3f|%23/i.test(url.pathname) || decoded.includes('//') || decoded.split('/').includes('..') || decoded.split('/').includes('.')) {
    throw new AppError('INVALID_URL', 'The source URL has an unsupported path.');
  }
  const path = url.pathname;
  let valid = false;
  if (url.hostname === 'osv.dev') {
    valid = path === '/' || path === '/list' || path === '/api/search_suggestions' || path === '/blog' || path.startsWith('/blog/')
      || /^\/vulnerability\/[^/]+\/?$/.test(path);
    if (path === '/list' && !validParameters(url, { q: 300, ecosystem: 200, after: 2048 })) valid = false;
    if (path === '/api/search_suggestions' && !validParameters(url, { q: 300 })) valid = false;
  } else if (url.hostname === 'api.osv.dev') {
    valid = /^\/v1\/(query|querybatch)$/.test(path) || /^\/v1\/vulns\/[^/]+$/.test(path);
    if (url.search) valid = false;
  } else if (url.hostname === 'google.github.io') {
    valid = path === '/osv.dev' || path.startsWith('/osv.dev/');
    if (path === '/osv.dev/assets/js/search-data.json' && url.search) valid = false;
  } else if (url.hostname === 'ossf.github.io') {
    valid = path === '/osv-schema' || path.startsWith('/osv-schema/');
  }
  if (!valid) throw new AppError('INVALID_URL', 'This URL is outside the supported OSV.dev source routes.');
  return url;
}

/** Race even injected/nonconforming clients against cancellation; discard late I/O. */
export function untilAborted<T>(task: Promise<T>, signal: AbortSignal, release?: (value: T) => void): Promise<T> {
  if (signal.aborted) {
    void task.then(value => release?.(value), () => {});
    return Promise.reject(abortError(signal));
  }
  return new Promise((resolve, reject) => {
    const cancel = () => { signal.removeEventListener('abort', cancel); reject(abortError(signal)); };
    signal.addEventListener('abort', cancel, { once: true });
    task.then(value => {
      signal.removeEventListener('abort', cancel);
      if (signal.aborted) { release?.(value); reject(abortError(signal)); }
      else resolve(value);
    }, error => { signal.removeEventListener('abort', cancel); reject(error); });
    if (signal.aborted) cancel();
  });
}

export async function boundedBody(response: Response, signal: AbortSignal, maxBytes = MAX_BODY_BYTES): Promise<string> {
  const declared = response.headers.get('content-length');
  if (declared && Number(declared) > maxBytes) {
    void response.body?.cancel().catch(() => {});
    throw new AppError('RESPONSE_TOO_LARGE', 'The upstream response exceeds the configured byte limit.');
  }
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const chunk = await untilAborted(reader.read(), signal);
      if (chunk.done) break;
      length += chunk.value.byteLength;
      if (length > maxBytes) throw new AppError('RESPONSE_TOO_LARGE', 'The upstream response exceeds the configured byte limit.');
      chunks.push(chunk.value);
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, length));
  } catch (error) {
    if (signal.aborted) throw abortError(signal);
    if (error instanceof AppError) throw error;
    throw new AppError('INVALID_RESPONSE', 'The upstream response could not be read as UTF-8.');
  } finally {
    void reader.cancel().catch(() => {});
    try { reader.releaseLock(); } catch { /* A cancelled read can still be settling. */ }
  }
}

function isChallenge(body: string): boolean {
  // Match verification machinery, never plain prose mentioning Cloudflare.
  const start = body.slice(0, 64_000);
  return /<title[^>]*>\s*(?:just a moment|attention required|verify you are human|security verification)[^<]*<\/title>/i.test(start)
    || /(?:id=["']challenge-form["']|\/cdn-cgi\/challenge-platform\/|cf-chl-(?:widget|challenge)|_cf_chl_opt)/i.test(start);
}

function snapshot(url: string, body: string, transport: Snapshot['transport'], status: number | null, contentType: string): Snapshot {
  return { url, body, fetchedAt: new Date().toISOString(), fromCache: false, transport, status, contentType,
    sha256: createHash('sha256').update(body).digest('hex') };
}

export class Transport {
  private readonly helper: SolverManager;
  private readonly lifetime = new AbortController();
  private cache = new Map<string, CacheEntry>();
  private cacheBytes = 0;
  private generation = 0;
  private pending = 0;
  private tail: Promise<unknown> = Promise.resolve();
  private closed = false;
  private cooldowns = new Map<string, number>();
  private lastStarted = 0;
  private requests = 0;
  private helperRequests = 0;
  private challengeRecoveries = 0;
  private cacheHits = 0;

  constructor(readonly config: Config = readConfig(), private readonly fetchImpl: typeof fetch = fetch) {
    this.helper = new SolverManager(config, fetchImpl);
  }

  async get(input: string, options: ReadOptions = {}): Promise<Snapshot> {
    const url = validateSourceUrl(input);
    if (/^\/v1\/(query|querybatch)$/.test(url.pathname)) throw new AppError('INVALID_URL', 'This API route requires a structured POST query.');
    return this.enqueue(url, 'GET', undefined, options);
  }

  async post(input: string, body: unknown, options: ReadOptions = {}): Promise<Snapshot> {
    const url = validateSourceUrl(input);
    if (url.hostname !== 'api.osv.dev' || !/^\/v1\/(query|querybatch)$/.test(url.pathname)) {
      throw new AppError('INVALID_URL', 'Structured POST requests are limited to OSV query and querybatch.');
    }
    let serialized: string;
    try { serialized = JSON.stringify(body); }
    catch { throw new AppError('INVALID_INPUT', 'The OSV query must be JSON-serializable.'); }
    if (typeof serialized !== 'string' || Buffer.byteLength(serialized) > 256 * 1024) throw new AppError('INVALID_INPUT', 'The OSV query is missing or too large.');
    return this.enqueue(url, 'POST', serialized, options);
  }

  private enqueue(url: URL, method: 'GET' | 'POST', body: string | undefined, options: ReadOptions): Promise<Snapshot> {
    if (this.closed) return Promise.reject(new AppError('TRANSPORT_CLOSED', 'The OSV.dev transport has closed.'));
    if (options.signal?.aborted) return Promise.reject(abortError(options.signal));
    if (this.pending >= MAX_PENDING) return Promise.reject(new AppError('CLIENT_BUSY', 'Too many OSV.dev reads are pending.'));
    const controller = new AbortController();
    const deadline = Date.now() + this.config.operationTimeoutMs;
    const timer = setTimeout(() => controller.abort(new AppError('TIMEOUT', 'The OSV.dev operation deadline expired, including queue wait.')), this.config.operationTimeoutMs);
    const signal = AbortSignal.any([controller.signal, this.lifetime.signal, ...(options.signal ? [options.signal] : [])]);
    const key = `${method} ${url.href} ${body ?? ''}`;
    const generation = this.generation;
    this.pending++;
    const task = this.tail.then(async () => {
      if (signal.aborted) throw abortError(signal);
      const cached = this.cache.get(key);
      if (!options.fresh && cached && cached.expires > Date.now()) {
        this.cache.delete(key); this.cache.set(key, cached); this.cacheHits++;
        return { ...cached.value, fromCache: true };
      }
      const remaining = this.cooldowns.get(url.origin) ?? 0;
      if (remaining > Date.now()) throw new AppError('RATE_LIMITED', 'The upstream source is in its retry cooldown.', { retryAfterMs: remaining - Date.now() });
      const pause = Math.max(0, this.lastStarted + this.config.requestIntervalMs - Date.now());
      if (pause) await delay(pause, undefined, { signal }).catch(() => { throw abortError(signal); });
      if (signal.aborted) throw abortError(signal);
      this.lastStarted = Date.now();
      const value = await this.read(url, method, body, { signal, deadline });
      if (signal.aborted) throw abortError(signal);
      if (!this.closed && generation === this.generation) this.remember(key, value);
      return value;
    });
    this.tail = task.catch(() => {});
    return untilAborted(task, signal).finally(() => { clearTimeout(timer); this.pending--; });
  }

  private async read(url: URL, method: 'GET' | 'POST', body: string | undefined, job: Job): Promise<Snapshot> {
    const api = url.hostname === 'api.osv.dev';
    const websiteJson = isWebsiteJson(url);
    if (!api && !websiteJson && this.config.mode === 'solver') return this.solver(url, job);
    try { return await this.http(url, method, body, job); }
    catch (error) {
      if (!api && !websiteJson && method === 'GET' && this.config.mode === 'auto' && error instanceof AppError && ['CHALLENGE_REQUIRED', 'ACCESS_DENIED'].includes(error.code)) {
        const value = await this.solver(url, job);
        this.challengeRecoveries++;
        return value;
      }
      throw error;
    }
  }

  private async fetchResponse(url: string | URL, init: RequestInit, signal: AbortSignal): Promise<Response> {
    try { return await untilAborted(this.fetchImpl(url, { ...init, signal, credentials: 'omit', redirect: 'manual' }), signal,
      late => { void late.body?.cancel().catch(() => {}); }); }
    catch (error) {
      if (signal.aborted) throw abortError(signal);
      if (error instanceof AppError) throw error;
      throw new AppError('NETWORK_ERROR', 'The source could not be reached. Check connectivity and retry.');
    }
  }

  private async http(initial: URL, method: 'GET' | 'POST', body: string | undefined, job: Job): Promise<Snapshot> {
    const timeout = new AbortController();
    const timer = setTimeout(() => timeout.abort(new AppError('TIMEOUT', 'The source HTTP request exceeded its deadline.')), this.config.timeoutMs);
    const signal = AbortSignal.any([job.signal, timeout.signal]);
    let url = initial;
    const api = initial.hostname === 'api.osv.dev';
    const websiteJson = isWebsiteJson(initial);
    const expectsJson = api || websiteJson;
    try {
      for (let redirects = 0; redirects <= MAX_REDIRECTS; redirects++) {
        if (signal.aborted) throw abortError(signal);
        this.requests++;
        const headers: Record<string, string> = { Accept: expectsJson ? 'application/json' : 'text/html, application/xhtml+xml, application/xml;q=0.9',
          'User-Agent': 'osvdev-mcp/1.0 (+https://github.com/Ximeeek/osvdev-mcp)' };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (url.hostname === 'osv.dev' && url.pathname === '/list' && url.searchParams.get('after')) headers['Turbo-Frame'] = 'vulnerability-table-page';
        const response = await this.fetchResponse(url, { method, headers, ...(body === undefined ? {} : { body }) }, signal);
        if ([301, 302, 303, 307, 308].includes(response.status)) {
          void response.body?.cancel().catch(() => {});
          if (method !== 'GET') throw new AppError('UNSAFE_REDIRECT', 'The official query endpoint unexpectedly redirected.');
          const location = response.headers.get('location');
          if (!location || redirects === MAX_REDIRECTS) throw new AppError('UNSAFE_REDIRECT', 'The source exceeded its safe redirect limit.');
          let target: URL;
          try { target = validateSourceUrl(new URL(location, url).href); }
          catch { throw new AppError('UNSAFE_REDIRECT', 'The source redirected outside its supported routes.'); }
          if (target.origin !== initial.origin) throw new AppError('UNSAFE_REDIRECT', 'The source redirected to a different origin.');
          if (initial.pathname === '/list' && initial.searchParams.get('after')
            && (target.pathname !== '/list' || target.search !== initial.search)) {
            throw new AppError('PAGINATION_CHANGED', 'The source redirect changed the requested search cursor.');
          }
          url = target; continue;
        }
        let result: string | undefined;
        if (response.status === 503 && !api && !response.headers.has('retry-after')) {
          result = await boundedBody(response, signal);
          if (isChallenge(result)) throw new AppError('CHALLENGE_REQUIRED', 'The source returned a verification page.');
        }
        if (response.status === 429 || response.status === 503) {
          const header = response.headers.get('retry-after');
          let retryAfterMs = header && /^\d+(?:\.\d+)?$/.test(header) ? Number(header) * 1000 : header ? Date.parse(header) - Date.now() : 60_000;
          if (!Number.isFinite(retryAfterMs) || retryAfterMs < 0) retryAfterMs = 60_000;
          retryAfterMs = Math.min(24 * 60 * 60 * 1000, Math.max(1000, retryAfterMs));
          this.cooldowns.set(initial.origin, Date.now() + retryAfterMs);
          void response.body?.cancel().catch(() => {});
          throw new AppError('RATE_LIMITED', 'The upstream source requested a retry delay.', { status: response.status, retryAfterMs });
        }
        result ??= await boundedBody(response, signal);
        if (!api && isChallenge(result)) throw new AppError('CHALLENGE_REQUIRED', 'The source returned a verification page.');
        if (response.status === 404) throw new AppError('NOT_FOUND', 'The requested source record or page was not found.');
        if (response.status === 401 || response.status === 403) throw new AppError('ACCESS_DENIED', 'The public source denied this request.', { status: response.status });
        if (!response.ok) throw new AppError('HTTP_ERROR', 'The source returned an unsuccessful response.', { status: response.status });
        const contentType = response.headers.get('content-type') ?? '';
        if (expectsJson && !/^application\/(?:[\w.+-]+\+)?json\b/i.test(contentType)) throw new AppError('INVALID_RESPONSE', 'The OSV JSON source did not return JSON.');
        if (!expectsJson && !/^(?:text\/html|application\/(?:xhtml\+xml|rss\+xml|atom\+xml|xml)|text\/xml)\b/i.test(contentType)) throw new AppError('INVALID_RESPONSE', 'The source did not return an HTML or XML document.');
        if (!result.trim()) throw new AppError('INVALID_RESPONSE', 'The source returned an empty document.');
        if (expectsJson) {
          try { JSON.parse(result); }
          catch { throw new AppError('INVALID_RESPONSE', 'The OSV JSON source returned malformed JSON.'); }
        }
        return snapshot(url.href, result, api ? 'official_api' : websiteJson ? 'website_json' : 'http_html', response.status, contentType);
      }
      throw new AppError('UNSAFE_REDIRECT', 'The source exceeded its safe redirect limit.');
    } finally { clearTimeout(timer); }
  }

  private async solver(url: URL, job: Job): Promise<Snapshot> {
    if (url.hostname === 'osv.dev' && url.pathname === '/list' && url.searchParams.get('after')) {
      throw new AppError('PAGINATION_TRANSPORT_UNSUPPORTED', 'Native OSV continuation requires a Turbo-Frame request header, which the browser helper cannot reliably send. Retry this cursor with direct HTTP.');
    }
    await this.helper.prepareAccess(job.signal);
    if (job.signal.aborted) throw abortError(job.signal);
    this.helperRequests++;
    const response = await this.fetchResponse(this.config.solverURL, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ cmd: 'request.get', url: url.href, maxTimeout: Math.max(1, Math.min(110_000, job.deadline - Date.now())) }),
    }, job.signal);
    // Never follow even a local redirect to another service.
    if (!response.ok || !/^application\/json\b/i.test(response.headers.get('content-type') ?? '')) {
      void response.body?.cancel().catch(() => {});
      throw new AppError('SOLVER_UNAVAILABLE', 'The local HTML helper did not return a successful JSON response.');
    }
    let envelope: unknown;
    try { envelope = JSON.parse(await boundedBody(response, job.signal, MAX_BODY_BYTES * 6 + 65_536)); }
    catch (error) {
      if (error instanceof AppError) throw error;
      throw new AppError('SOLVER_INVALID_RESPONSE', 'The local HTML helper returned malformed JSON.');
    }
    const value = envelope as { status?: unknown; solution?: { url?: unknown; response?: unknown; status?: unknown } } | null;
    if (!value || value.status !== 'ok') throw new AppError('SOLVER_FAILED', 'The local HTML helper could not obtain readable source HTML.');
    const solution = value.solution;
    if (!solution || typeof solution.url !== 'string' || typeof solution.response !== 'string'
      || !Number.isInteger(solution.status) || (solution.status as number) < 100 || (solution.status as number) > 599) {
      throw new AppError('SOLVER_INVALID_RESPONSE', 'The local HTML helper omitted its rendered document or source URL.');
    }
    let target: URL;
    try { target = validateSourceUrl(solution.url); }
    catch { throw new AppError('UNSAFE_REDIRECT', 'The local HTML helper reached an unsupported source route.'); }
    const advisory = /^\/vulnerability\/[^/]+\/?$/;
    const canonicalAdvisory = url.hostname === 'osv.dev' && advisory.test(url.pathname)
      && advisory.test(target.pathname) && !target.search;
    const missingAdvisorySearch = url.hostname === 'osv.dev' && advisory.test(url.pathname)
      && target.pathname === '/list' && [...target.searchParams.keys()].length === 1
      && target.searchParams.get('q') === decodeURIComponent(url.pathname.replace(/^\/vulnerability\//, '').replace(/\/$/, ''));
    if (target.origin !== url.origin || ((!canonicalAdvisory && !missingAdvisorySearch)
      && (target.pathname !== url.pathname || target.search !== url.search))) {
      throw new AppError('UNSAFE_REDIRECT', 'The local HTML helper reached a different source document.');
    }
    if (Buffer.byteLength(solution.response) > MAX_BODY_BYTES) throw new AppError('RESPONSE_TOO_LARGE', 'The rendered source exceeds the configured byte limit.');
    if (!solution.response.trim() || isChallenge(solution.response)) throw new AppError('SOLVER_FAILED', 'The local HTML helper returned an unresolved verification page.');
    if (solution.status === 404) throw new AppError('NOT_FOUND', 'The requested source record or page was not found.');
    if (solution.status === 401 || solution.status === 403) throw new AppError('ACCESS_DENIED', 'The rendered public source denied this request.');
    if (solution.status === 429 || solution.status === 503) {
      this.cooldowns.set(url.origin, Date.now() + 60_000);
      throw new AppError('RATE_LIMITED', 'The rendered source requested a retry delay.', { retryAfterMs: 60_000 });
    }
    if ((solution.status as number) < 200 || (solution.status as number) >= 300) throw new AppError('HTTP_ERROR', 'The local helper reported an unsuccessful source response.');
    if (!/<(?:!doctype\s+html|html|turbo-frame|article|main)\b/i.test(solution.response)) throw new AppError('SOLVER_INVALID_RESPONSE', 'The local HTML helper did not return a recognizable HTML document.');
    // FlareSolverr 3.x supplies a synthetic solution.status. Do not claim an
    // observed upstream HTTP status for a rendered-browser response.
    return snapshot(target.href, solution.response, 'solver_html', null, 'text/html');
  }

  private remember(key: string, value: Snapshot): void {
    const previous = this.cache.get(key);
    if (previous) { this.cacheBytes -= previous.bytes; this.cache.delete(key); }
    const bytes = Buffer.byteLength(key) + Buffer.byteLength(JSON.stringify(value));
    if (this.config.cacheTtlMs <= 0 || bytes > MAX_CACHE_BYTES) return;
    this.cache.set(key, { value, expires: Date.now() + this.config.cacheTtlMs, bytes });
    this.cacheBytes += bytes;
    while (this.cacheBytes > MAX_CACHE_BYTES || this.cache.size > 128) {
      const first = this.cache.keys().next().value;
      if (first === undefined) break;
      this.cacheBytes -= this.cache.get(first)!.bytes; this.cache.delete(first);
    }
  }

  clearCache(): number { const count = this.cache.size; this.generation++; this.cache.clear(); this.cacheBytes = 0; return count; }
  status() {
    return { configuredTransport: this.config.mode, requests: this.requests, helperRequests: this.helperRequests,
      challengeRecoveries: this.challengeRecoveries, cacheHits: this.cacheHits, cacheEntries: this.cache.size, cacheBytes: this.cacheBytes,
      cacheTtlMs: this.config.cacheTtlMs, pendingReads: this.pending, maxPendingReads: MAX_PENDING,
      maxBodyBytes: MAX_BODY_BYTES, maxCacheBytes: MAX_CACHE_BYTES,
      timeoutMs: this.config.timeoutMs, operationTimeoutMs: this.config.operationTimeoutMs,
      requestIntervalMs: this.config.requestIntervalMs,
      cooldowns: [...this.cooldowns].filter(([, until]) => until > Date.now()).map(([origin, until]) => ({ origin, retryAfterMs: until - Date.now() })),
      helper: this.helper.status(), closed: this.closed, persistentContentStorage: false, cookiesExported: false };
  }
  prepareAccess(signal?: AbortSignal) {
    if (this.closed) return Promise.reject(new AppError('TRANSPORT_CLOSED', 'The OSV.dev transport has closed.'));
    return this.helper.prepareAccess(AbortSignal.any([this.lifetime.signal, ...(signal ? [signal] : [])]));
  }
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.lifetime.abort(new AppError('TRANSPORT_CLOSED', 'The OSV.dev transport has closed.'));
    this.clearCache();
    await this.helper.close();
    await this.tail;
  }
}
