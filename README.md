Built by Olivia — https://discord.gg/ojailbreaks

# osvdev-mcp

Audit repairs and reproducible validation: [9 December 2026 resolution](docs/audit-resolution.md).

[![CI](https://github.com/Ximeeek/osvdev-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Ximeeek/osvdev-mcp/actions/workflows/ci.yml)

Read-only OSV.dev research through **23 MCP tools**, a research resource and a
prompt. Native HTML supplies vulnerability discovery, advisory reading,
relationships, ecosystems and blog articles. The official API supplies precise
package/version, package URL, Git commit and batch matching. Exact JSON retains
all schema extensions; character and item continuations expose source coverage.

No API key, account, local vulnerability database or browser is needed for normal
public access. Initialization and tool discovery work offline. Node.js **22+**;
stdio only, with protocol messages on stdout.

## Install and connect

```sh
git clone https://github.com/Ximeeek/osvdev-mcp.git
cd osvdev-mcp
npm ci --include=dev --no-audit --no-fund
npm run build
npm run test:health
```

Use an absolute path to the built entrypoint in a client's MCP configuration:

```json
{
  "mcpServers": {
    "osvdev": {
      "command": "node",
      "args": ["/absolute/path/to/osvdev-mcp/dist/server.js"],
      "env": {
        "OSVDEV_TRANSPORT": "auto"
      }
    }
  }
}
```

On Windows, use a forward-slash absolute path such as
`C:/tools/osvdev-mcp/dist/server.js`, or double each backslash in JSON. Use an
absolute path to `node.exe` if the client has a restricted PATH. Allow a tool
timeout of at least 180 seconds if optional helper preparation is enabled.

Codex CLI can register the same local checkout:

```sh
codex mcp add osvdev -- node /absolute/path/to/osvdev-mcp/dist/server.js
```

The repository is distributed through GitHub source and the hub contract; it is
not published to npm. Run the locked build from the clone before launching.
Only the optional helper needs writable durable storage. Its default directory
is `.osvdev-mcp` under the runtime working directory; `OSVDEV_DATA_DIR` can name
an absolute external directory. No files are created during discovery.

## Tools

| Tool | Purpose and source |
| --- | --- |
| `search_vulnerabilities` | Native HTML metadata index, optional ecosystem, genuine keyset continuation. |
| `suggest_queries` | Website JSON search hints, not findings. |
| `list_ecosystems` | Native filter options plus homepage global counts. |
| `get_vulnerability` | Advisory HTML, original source, dates, withdrawal, canonical ID and body. |
| `get_record` | Complete official OSV JSON in recoverable text windows. |
| `read_vulnerabilities` | Up to three HTML reads with independent provenance and partial errors. |
| `get_affected` | One exact affected entry, ranges/events/versions and ecosystem fields. |
| `get_references` | Typed official reference URLs; external links remain inert. |
| `get_relations` | Displayed aliases, related IDs, upstream and downstream with direction retained. |
| `get_fixes` | Source range boundaries in their original order; no universal upgrade verdict. |
| `query_package` | Official name+ecosystem or purl matching, optional exact version. |
| `query_commit` | Official commit-aware matching for a full Git hash. |
| `query_batch` | Up to 25 queries; ordered IDs/modified responses and per-item tokens. |
| `compare_versions` | Up to 20 independent version matches, retaining input order. |
| `list_blog` | Original OSV article previews and dates. |
| `read_blog_post` | Native OSV article HTML as inert Markdown. |
| `search_documentation` | Local terms over OSV's official published documentation index. |
| `read_documentation` | Official docs/schema HTML, recoverable body and links. |
| `research_guide` | Offline query, evidence, range and continuation guidance. |
| `source_status` | Offline configuration/counters/cache/cooldowns/helper state. |
| `osv_status` | One fresh real listing sample; optional, not routine preflight. |
| `prepare_access` | Deliberately prepare/reuse the optional local helper. |
| `clear_cache` | Clear only this process memory cache; preserve upstream cooldowns. |

Resource: `osvdev://research-guide`. Prompt: `research`, with argument `topic`.

Examples of tool arguments:

```json
{"query":"log4j","ecosystem":"Maven","maxItems":16}
```

```json
{"name":"org.apache.logging.log4j:log4j-core","ecosystem":"Maven","version":"2.14.1"}
```

```json
{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}
```

```json
{"id":"GHSA-jfh8-c2jp-5v3q","affectedIndex":0,"maxContentChars":16000}
```

Native search matches indexed IDs/aliases/upstream IDs and package, ecosystem
or repository tokens. It does **not** search advisory summaries/details as full
text. Search rows contain upstream previews. Ecosystem counts are global and can
overlap. Use official matching tools for version/commit questions; missing OSV
matches do not prove software is safe. No local dependency, lockfile, SBOM or
container scan is implied. [Tool design](docs/TOOL-DESIGN.md) records the source
choices and verified HTML layouts.

## Pagination and accuracy

Every live result carries source URL, fetch time, transport, cache state and a
SHA-256 `snapshotId`. Preserve the original query/ID and filters. Follow local
`coverage.nextOffset` with `snapshotId` **before** an upstream page token/cursor.
`SNAPSHOT_CHANGED` means restart at zero. An offset without the source fingerprint
returns `SNAPSHOT_REQUIRED`. Source snapshots are live and do not form a global
atomic database view.

Native search uses `pagination.nextAfter` with unchanged `query` and `ecosystem`.
The server supplies the required `Turbo-Frame` header; otherwise OSV redirects
page two back to page one. API query tools use `coverage.nextPageToken` as
`pageToken`. Batches expose a separate token per item; continue that item with
`query_package` or `query_commit` and its original query.

`get_record` and `get_affected` return exact JSON **text windows**. Concatenate
their `json` fields in offset order, then parse. Partial JSON is not independently
valid JSON. Text offsets count UTF-16 units without splitting surrogate pairs.
HTML metadata and exact API data keep separate fetch/source timestamps.

Withdrawn records, absent records, malformed layouts, denied access, rate limits
and timeouts have different outcomes. No access/parse failure becomes a successful
empty query. Aliases, related records and upstream/downstream differ. A `fixed`
event closes one range; `limit` is not a fix; `last_affected` is inclusive.

## Autonomous HTML access

OSV's public pages currently respond directly through Google Frontend. No live
Cloudflare challenge was observed during validation. Automatic mode tries HTTP
first, then optional local **FlareSolverr 3.5.2** for challenged HTML. Windows x64
can lazily download a SHA-256-pinned official release and start it hidden when a
research tool needs it. No browser/helper starts during installation, build or
MCP discovery. Managed processes are cleaned up on shutdown; an externally owned
helper is reused without being stopped.

The real helper was tested against OSV advisory/search HTML. Mocked challenge
responses exercise automatic recovery. Those tests do not establish that every
future challenge is solvable. Unresolved challenges remain explicit errors;
there is no manual browser verification requirement hidden in startup.

Linux/macOS can use an existing loopback helper, for example:

```sh
docker compose -f compose.html-solver.yaml up -d
```

Set `OSVDEV_SOLVER_AUTO_START=false` when using that external service. The image
is pinned by digest and port 8191 binds to loopback. Direct HTTP works across
platforms without Docker.

The browser helper cannot reliably send OSV's Turbo header, so helper-only
native `after` continuation returns `PAGINATION_TRANSPORT_UNSUPPORTED`. Direct
HTTP pagination supplies it correctly. APIs, suggestions and the documentation
JSON index always use HTTP. Helper-rendered HTTP status is synthetic and is
reported as `null`. Cookies and arbitrary helper errors are never exported.

## Configuration

Variables are read from the launch environment; `.env` files are not loaded.

| Variable | Default | Allowed values |
| --- | --- | --- |
| `OSVDEV_TRANSPORT` | `auto` | `auto`, `http`, `solver` (upstream HTML only; MCP stays stdio). |
| `OSVDEV_TIMEOUT_MS` | `20000` | 250–120000 ms per direct HTTP request. |
| `OSVDEV_OPERATION_TIMEOUT_MS` | `180000` | 1000–300000 ms, including queue/helper/multi-read work. |
| `OSVDEV_CACHE_TTL_MS` | `60000` | 0–3600000 ms; zero disables cache reuse. |
| `OSVDEV_REQUEST_INTERVAL_MS` | `200` | 0–10000 ms between requests, plus source cooldowns. |
| `OSVDEV_SOLVER_URL` | `http://127.0.0.1:8191/v1` | Local loopback HTTP `/v1`, no credentials or query. |
| `OSVDEV_SOLVER_AUTO_START` | `true` on Windows | `true`/`false`; non-Windows requires an existing helper. |
| `OSVDEV_DATA_DIR` | runtime cwd + `.osvdev-mcp` | Optional absolute durable directory, outside source revisions. |

Read queues are bounded, body limit is 8 MiB, cache limit is 32 MiB / 128 entries,
and serialized tool results have a 700000-byte ceiling before duplicated MCP
text/structured output. Oversized results fail explicitly; reduce the requested
window or batch. Cancellation and shutdown abort pending work. `429`/`503`
cooldowns honor `Retry-After`; a cache clear cannot erase them. Source URLs and
redirects are allowlisted. No tool fetches arbitrary external references.

## xim3k hub

Includes schema-1 `xim3k-hub.json`, optional guided profiles in
`xim3k-hub.setup.json`, and [HUB-COMPATIBILITY.md](HUB-COMPATIBILITY.md).
Stable ID **`osvdev`**, tracked public branch **`main`**, environment prefix
**`OSVDEV_`**, entrypoint **`dist/server.js`**, minimum Node **22**.

The current hub has a compiled catalog and does not discover new repositories
automatically. This repository is ready for a future catalog admission; a
separate hub change/release is required before its UI can install it. The hub
repository was inspected read-only and remains unchanged. The standalone strict
validator checks source compatibility, not catalog admission or desktop lifecycle.
Direct client configuration works independently.

## Verification and maintenance

```sh
npm ci --include=dev --no-audit --no-fund
npm run check
npm run build
npm test
npm run check:hub
npm run test:health
npm run test:live
```

`test:health` runs the real JSON-lines handshake from an external empty durable
cwd while blocking network fetches and child processes. It checks protocol
`2024-11-05`, unique tools, stdout limits, no side effects and clean exit.
`test:live` runs two bounded passes through real MCP stdio, not just direct
functions. `OSVDEV_LIVE_REPETITIONS=1..5` changes that count.

```sh
npm run test:helper
```

The separate helper smoke is opt-in and can download the pinned Windows release.
It uses an external temporary directory and loopback port 8197 by default;
`OSVDEV_DATA_DIR`/`OSVDEV_SOLVER_URL` can override those test values. It retains
the verified helper installation for reuse, stops its owned processes, and never
includes downloaded binaries in the repository. Linux requires an existing helper.

Observed validation results, runtime versions and limits:
[VALIDATION.md](docs/VALIDATION.md), [direct report](docs/live-validation.json),
[helper report](docs/helper-validation.json). CI checks Node 22/24 on Windows and
Linux. Live checks are opt-in because upstream content/availability can change.

See [CONTRIBUTING.md](CONTRIBUTING.md) for compatible updates and focused commit
guidance. Source software is MIT. OSV aggregates independent advisory providers
with differing licenses; cite original source/import/reference URLs and dates.
No general data relicensing is implied. [Third-party notices](THIRD-PARTY-NOTICES.md)
identify reused helper code and original projects. Unofficial and unaffiliated
with OSV, Google, OpenSSF or original advisory publishers.
