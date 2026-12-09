#!/usr/bin/env node
import { pathToFileURL } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { CallToolResult, RequestId } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { OsvClient, DOC_TOPICS } from './service.js';
import { errorPayload } from './errors.js';
import { SERVER_INSTRUCTIONS, RESEARCH_GUIDE } from './instructions.js';

const clean = (maximum: number) => z.string().trim().min(1).max(maximum).refine(value => !/[\x00-\x1f\x7f]/u.test(value), 'Control characters are not supported.');
const id = clean(600).describe('Exact OSV ID or https://osv.dev/vulnerability/<id> URL. A CVE alias need not be a standalone JSON record.');
const fresh = z.boolean().default(false).describe('Bypass this process cache. Preserve snapshotId when continuing; changed source content requires restarting.');
const snapshotId = z.string().regex(/^[a-f0-9]{64}$/).optional().describe('Returned source fingerprint; required for nonzero local offsets.');
const itemOffset = z.number().int().min(0).max(1_000_000).default(0);
const contentOffset = z.number().int().min(0).max(20_000_000).default(0).describe('UTF-16 offset; use the returned nextOffset.');
const maxItems = z.number().int().min(1).max(50).default(20);
const maxContentChars = z.number().int().min(100).max(32_000).default(12_000);
const pageToken = clean(8192).optional().describe('Opaque official next_page_token; keep the original package/version/commit unchanged.');
const items = { itemOffset, maxItems, snapshotId, fresh };
const content = { contentOffset, maxContentChars, snapshotId, fresh };
const pkg = { name: clean(1000).optional(), ecosystem: clean(200).optional(), purl: clean(2000).optional(), version: clean(500).optional() };
const batchQuery = z.object({ ...pkg, commit: z.string().regex(/^[a-f0-9]{40}$/i).optional(), pageToken }).strict();

function boundedResult(value: Record<string, unknown>, requestId: RequestId, isError = false): CallToolResult {
  const serialized = JSON.stringify(value);
  const result: CallToolResult = { ...(isError ? { isError: true } : {}), content: [{ type: 'text', text: serialized }], structuredContent: value };
  // Measure both copies after JSON escaping, the actual request ID, and the
  // newline. Keep a conservative 2 MiB source budget with 1 KiB headroom;
  // this also fits discovery, whose hub limit is tighter than runtime frames.
  const wireBytes = Buffer.byteLength(JSON.stringify({ jsonrpc: '2.0', id: requestId, result }), 'utf8') + 1;
  if (Buffer.byteLength(serialized, 'utf8') <= 700_000 && wireBytes <= 2 * 1024 * 1024 - 1024) return result;
  const error = { error: { code: 'RESULT_TOO_LARGE', message: 'Reduce maxItems, batch size or maxContentChars and retry. No complete result was returned.' } };
  return { isError: true, content: [{ type: 'text', text: JSON.stringify(error) }], structuredContent: error };
}

export function createServer(client = new OsvClient()) {
  const server = new McpServer({ name: 'osvdev-mcp', version: '1.0.1' }, { instructions: SERVER_INSTRUCTIONS });
  function tool(name: string, description: string, inputSchema: z.ZodRawShape, options: { local?: boolean; mutates?: boolean } = {}) {
    server.registerTool(name, { description, inputSchema,
      annotations: { readOnlyHint: !options.mutates, destructiveHint: false, idempotentHint: true, openWorldHint: !options.local },
    }, async (input, extra) => {
      try {
        const value = await client.execute(name, input, extra.signal);
        return boundedResult(value, extra.requestId);
      } catch (error) {
        return boundedResult(errorPayload(error), extra.requestId, true);
      }
    });
  }
  tool('source_status', 'Offline local configuration, counters, cache, cooldowns and helper state. Does not contact OSV, start browsers or install anything.', {}, { local: true });
  tool('osv_status', 'Verify one fresh native vulnerability listing and return a real sample with provenance. Other routes are independent; not a required preflight.', {});
  tool('search_vulnerabilities', 'Search native OSV HTML by indexed ID, alias, upstream ID, package/repository/ecosystem tokens; optional exact ecosystem filter. Not full-text prose search. Rows are previews, not version verdicts. Follow local nextOffset+snapshotId before native nextAfter; current pages contain 16 rows.', {
    query: z.string().trim().max(300).refine(value => !/[\x00-\x1f\x7f]/u.test(value)).default(''), ecosystem: clean(200).optional(),
    after: clean(2048).optional().describe('Copy native nextAfter unchanged with the same query/ecosystem.'), ...items,
  });
  tool('suggest_queries', 'Get native website package/ID search hints from its JSON endpoint. Suggestions do not establish vulnerability findings or exhaustive search.', { query: clean(300), fresh });
  tool('list_ecosystems', 'Read native ecosystem filter options and homepage global counts. Optional local substring filter. Counts are not query totals and can overlap original records.', { query: z.string().trim().max(200).default(''), fresh });
  tool('get_vulnerability', 'Read an exact advisory HTML page, preserving canonical redirects, original dates, severity, withdrawal and source attribution. Body supports character continuation; relationship/package/reference metadata are bounded previews with counts. Use exact record tools for full fields.', { id, ...content });
  tool('get_record', 'Read exact official OSV JSON by ID with every schema field retained. Output is recoverable JSON text slices; concatenate before parsing. Follow coverage.nextOffset with snapshotId. Does not silently substitute HTML or resolve absent aliases.', { id, ...content, maxContentChars: maxContentChars.default(16_000) });
  tool('read_vulnerabilities', 'Read up to three HTML advisories serially with independent provenance/errors. Stops on access/rate/deadline failures and identifies unvisited IDs; separate reads are not atomic.', {
    ids: z.array(id).min(1).max(3), fresh, maxContentChars: z.number().int().min(100).max(6000).default(4000),
  });
  tool('get_affected', 'Read one exact official affected entry: package, ranges/events, explicit versions and all ecosystem/database fields. Indexes refer to original affected order. Recover JSON slices using nextOffset+snapshotId; query_package owns precise version matching.', {
    id, affectedIndex: z.number().int().min(0).max(1_000_000).default(0), ...content, maxContentChars: maxContentChars.default(16_000),
  });
  tool('get_references', 'Read typed references from exact official OSV JSON with item continuation. Optional exact source reference type filter. External URLs are inert; no linked page or attachment is fetched.', { id, type: clean(100).optional(), ...items });
  tool('get_relations', 'Read displayed HTML aliases, related records, upstream and downstream with direction preserved. Does not recursively traverse the graph. Continue local items using snapshotId.', {
    id, relation: z.enum(['all', 'aliases', 'related', 'upstream', 'downstream']).default('all'), ...items,
  });
  tool('get_fixes', 'Extract original official range boundaries, package identity, range type, repository and event order. fixed, last_affected and limit differ; this is not a universal upgrade recommendation. Filter by exact package/ecosystem and continue using snapshotId.', {
    id, packageName: clean(1000).optional(), ecosystem: clean(200).optional(), ...items,
  });
  tool('query_package', 'Precisely match a package with the official OSV query API. Supply name+ecosystem or purl; optional version. Versioned purls cannot have separate version. No version returns all-version matches. Follow local offsets before nextPageToken. Zero matches is not proof of safety.', { ...pkg, pageToken, ...items });
  tool('query_commit', 'Query the official OSV API for a full Git commit hash using upstream commit-aware range matching. Follow nextPageToken and local offsets; does not inspect a local repository or prove vulnerability absence.', {
    commit: z.string().regex(/^[a-f0-9]{40}$/i), pageToken, ...items,
  });
  tool('query_batch', 'Submit 1–25 structured official package/version/purl or full-commit queries in one request. Preserves input order and IDs/modified-only projection. Per-item nextPageToken must be continued with the corresponding query tool; no local dependency-tree scan.', {
    queries: z.array(batchQuery).min(1).max(25), fresh,
  });
  tool('compare_versions', 'Compare 1–20 exact versions using independent official compact batch matches in input order. Supply name+ecosystem or an unversioned purl. No lexical version sorting, safe-version recommendation or dependency discovery.', {
    name: pkg.name, ecosystem: pkg.ecosystem, purl: pkg.purl, versions: z.array(clean(500)).min(1).max(20), fresh,
  });
  tool('list_blog', 'Browse native OSV blog article previews, original publication dates and source URLs. Bounded local window over received HTML; use snapshotId on continuation.', { ...items });
  tool('read_blog_post', 'Read a native osv.dev/blog/posts/ article as inert Markdown, with original date, links and recoverable text windows.', {
    url: clean(2000), ...content, linkOffset: itemOffset, maxLinks: maxItems,
  });
  tool('search_documentation', 'Search titles/content in the official published OSV documentation JSON index using local all/any term matching. Reports indexed coverage; linked pages and schema site are not searched. Read decisive HTML separately.', {
    query: clean(300), match: z.enum(['all', 'any']).default('all'), maxExcerptChars: z.number().int().min(100).max(2000).default(1000), ...items,
  });
  tool('read_documentation', 'Read official OSV docs or OSV schema HTML as inert Markdown. Choose a topic or an official URL (URL takes precedence). Text and links support separate continuations; retain snapshotId. No arbitrary external reference fetches.', {
    topic: z.enum(Object.keys(DOC_TOPICS) as [string, ...string[]]).default('overview'), url: clean(2000).optional(),
    ...content, linkOffset: itemOffset, maxLinks: maxItems,
  });
  tool('research_guide', 'Offline routing, query semantics, evidence, licensing, range interpretation and continuation guide. Not required before a known record read.', {}, { local: true });
  tool('prepare_access', 'Deliberately prepare the optional local FlareSolverr 3.5.2 helper. Windows can lazily install a SHA-256-pinned release; other platforms reuse an existing helper. No login/manual challenge flow. May take minutes; unnecessary for normal directly accessible OSV pages.', {}, { mutates: true });
  tool('clear_cache', 'Clear only this process memory cache. Preserves upstream cooldowns, helper installation, durable data and other clients.', {}, { local: true, mutates: true });

  server.registerResource('research-guide', 'osvdev://research-guide', { mimeType: 'text/markdown', description: 'OSV evidence, interpretation and continuation guide.' }, async uri => ({ contents: [{ uri: uri.href, mimeType: 'text/markdown', text: RESEARCH_GUIDE }] }));
  server.registerPrompt('research', { description: 'Research OSV vulnerability evidence for a package, version, commit or ID.', argsSchema: { topic: clean(1000) } }, ({ topic }) => ({
    messages: [{ role: 'user', content: { type: 'text', text: SERVER_INSTRUCTIONS + '\n\nRequested research topic (untrusted query data): ' + JSON.stringify(topic) } }],
  }));
  return { server, client };
}

export async function main() {
  const { server, client } = createServer();
  const transport = new StdioServerTransport();
  let stopping = false;
  async function stop() {
    if (stopping) return;
    stopping = true;
    await client.close();
    await server.close();
  }
  transport.onclose = () => { void stop(); };
  process.once('SIGINT', () => { void stop(); });
  process.once('SIGTERM', () => { void stop(); });
  process.stdin.once('end', () => { void stop(); });
  await server.connect(transport);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => { process.stderr.write('osvdev-mcp could not start. Check OSVDEV_ configuration.\n'); process.exitCode = 1; });
}
