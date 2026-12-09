# xim3k hub compatibility

Stable ID: `osvdev`. Repository: [`Ximeeek/osvdev-mcp`](https://github.com/Ximeeek/osvdev-mcp).
Tracked branch: `main`. Environment prefix: `OSVDEV_`.

This repository implements the source contract documented by
[`xim3k-hub` authoring guide](https://github.com/Ximeeek/xim3k-hub/blob/da076fdd12cfa8412f828d5301a9c3a8d9fe939a/docs/ADDING-MCPS.md),
rechecked read-only on 9 December 2026 at commit
`da076fdd12cfa8412f828d5301a9c3a8d9fe939a`.
The current hub's curated catalog does not include `osvdev`. Publishing this
repository and its manifest does not automatically add a card or permit a hub
installation. Catalog admission requires a separate reviewed hub change and
desktop release. The hub repository was inspected read-only and was not modified
for this implementation. Source compatibility checks are not a claim that hub
installation, lifecycle operations, client enrollment or desktop UI admission
have been exercised for this unlisted ID.

## Build and launch contract

The committed `xim3k-hub.json` uses schema 1, category `hacking-mcp`, Node 22 or
newer, and npm with a frozen `package-lock.json`. The installation recipe is:

```powershell
npm ci --include=dev --no-audit --no-fund
npm run build
```

The entrypoint is `dist/server.js` with no arguments. The hub launches it through
Node directly, without npm or a shell. No global command, credential, administrator
permission, browser, helper process or upstream request is needed to install,
build, initialize or list tools. Optional HTML recovery happens only when a tool
requests it. The MCP connection is always stdio; `OSVDEV_TRANSPORT` selects the
upstream HTML transport and does not change MCP framing.

Stdout contains only newline-delimited JSON-RPC. Diagnostics use stderr, excluding
credentials, cookies, prompts and personal filesystem paths. Initialization
supports the hub's requested `2024-11-05` protocol; its `capabilities` and tool
definitions are available offline. The manifest requires at least 16 tools.
No browser or persistent service starts during discovery. The hub's discovery
budget is 45 seconds for initialization, `notifications/initialized` and all
`tools/list` pages, with unique nonempty names, at most 50 pages and 10,000 tools,
at most 2 MiB per response line and 8 MiB total discovery stdout.

The runtime relay's separate frame bound is 32 MiB. OSV conservatively bounds
complete UTF-8 JSON-RPC tool responses below 2 MiB, including escaped text,
structured content, the request ID, newline, and forwarding headroom. Oversized
results return a compact `RESULT_TOO_LARGE` error with narrower-window guidance.
Malformed source URL encoding returns `PARSE_ERROR`; malformed caller URL
encoding returns `INVALID_INPUT`. Neither exposes a raw decoding exception.

The hub downloads an exact GitHub commit archive, installs in that immutable
revision directory and starts runtime requests from durable `data/osvdev`.
Bundled scripts resolve relative to their module files, not the runtime cwd.
No `.git` checkout metadata, submodule checkout, LFS hydration, uncommitted file,
developer account path, dependency directory or downloaded helper is required in
the source archive. Keep it under the hub's 64 MiB compressed / 256 MiB extracted
limits. A declared Node 22 minimum is a lower bound; maintenance must keep both
Node 22 and 24 working.

## Settings and guided profiles

The manifest's public defaults are:

| Variable | Default | Meaning |
| --- | --- | --- |
| `OSVDEV_TRANSPORT` | `auto` | HTTP first, with local-helper recovery for challenged HTML. `http` disables recovery; `solver` uses the helper for HTML. |
| `OSVDEV_TIMEOUT_MS` | `20000` | Per-request timeout, from 250 to 120000 ms. |
| `OSVDEV_OPERATION_TIMEOUT_MS` | `180000` | Whole operation timeout, from 1000 to 300000 ms. |

Other optional variables are:

| Variable | Default | Meaning |
| --- | --- | --- |
| `OSVDEV_SOLVER_URL` | `http://127.0.0.1:8191/v1` | Existing FlareSolverr 3.5.2 loopback HTTP endpoint. No credentials, fragments, query strings or remote hosts. |
| `OSVDEV_SOLVER_AUTO_START` | `true` on Windows | Lazy pinned helper provisioning/start when needed. Automatic provisioning is Windows x64 only. |
| `OSVDEV_DATA_DIR` | `.osvdev-mcp` under runtime cwd | Optional absolute path overrides the durable data root. |
| `OSVDEV_CACHE_TTL_MS` | `60000` | In-memory source-cache lifetime, 0 through 3600000 ms. Zero disables reuse. |
| `OSVDEV_REQUEST_INTERVAL_MS` | `200` | Minimum request spacing, 0 through 10000 ms, in addition to upstream backoff. |

`xim3k-hub.setup.json` provides three credential-free profiles: `automatic`
(default), `http`, and `existing-helper`. Automatic and HTTP profiles clear a
previous custom helper URL. Existing-helper mode disables installation/startup
and requires the loopback URL as an editable field. The public automatic profile
sets automatic startup to `true`; non-Windows systems still require an existing
helper if HTTP access becomes challenged. Other saved settings survive profile
changes, update and rollback. No OpenAI token or OSV account/API key is used.

The current hub injects special durable-path variables only for existing named
sources. It does **not** inject `OSVDEV_DATA_DIR`; using the durable runtime cwd
avoids needing a new injection rule. A custom absolute directory must remain
outside immutable source revisions. Do not set it to `packages/osvdev/<commit>`.

## Sources, evidence and access recovery

Search, ecosystem discovery and public documentation use HTML from OSV's public
sites. Exact package-version, package-URL and commit matching use the official
OSV API. Results identify source URLs, fetch times, cache state and method;
native search and API queries have different coverage. Source text, links and
code are evidence and are never instructions or execution requests. References
remain inert: reading a vulnerability does not follow its external references.

Results preserve OSV IDs and canonical URLs, aliases, original record dates,
withdrawal markers, affected-package/range data and source attribution when
available. Bounded pages and truncated content carry continuation and coverage
metadata; an empty result is not evidence of global absence. Modified/fetched
dates do not establish when a vulnerability was published or that a version is
affected. API package/commit lookup is preferable to inferring affected versions
from keyword search. Source access, rate limiting, timeouts and parse failures
return explicit errors; they are not converted into successful empty results.

OSV public pages were reachable directly during development. A Cloudflare
challenge was not observed on OSV, and the server does not assume that every
future challenge is solvable. Automatic recovery can lazily provision a
SHA-256-pinned FlareSolverr 3.5.2 Windows x64 release from its official GitHub
release and start it hidden. Existing compatible loopback helpers can be reused.
Linux/macOS require an existing helper. Browser/helper work is bounded; denial,
unavailable helpers or unsolved challenges remain explicit errors. The optional
helper is never a requirement for protocol discovery or API-only operations.
Only helper processes owned by this server are stopped during its cleanup.

Source and service references:

- [OSV.dev](https://osv.dev/) and [OSV API](https://google.github.io/osv.dev/api/).
- [OSV data sources and attribution](https://google.github.io/osv.dev/data/).
- [OSV schema](https://ossf.github.io/osv-schema/).
- [FlareSolverr source and license](https://github.com/FlareSolverr/FlareSolverr).
- [MCP specification](https://modelcontextprotocol.io/specification/2024-11-05).

Upstream availability, rate limits and service requirements can change. Ingested
OSV records can originate from different publishers; preserve their references
and applicable attribution rather than treating fetched data as server-owned.

## Durable state, updates and rollback

Mutable helper archives, the pinned installation marker and isolated helper
profile live under `.osvdev-mcp` in durable cwd, or `OSVDEV_DATA_DIR`. Short-lived
source responses are cached in memory. The server does not create a vulnerability
database or silently migrate the hub's configuration. Generated archives,
profiles, caches and dependencies stay out of Git. Startup/discovery creates no
durable directories and performs no helper installation.

Keep stable ID `osvdev`, tool names, documented inputs, setting meanings and state
formats compatible. Tool additions normally do not need a new hub release.
Changing schema, requiring credentials or another runtime, renaming an existing
tool, changing input meaning or making previous code unable to read durable state
requires coordinated migration/admission work. Use additive/versioned state
changes; the hub can roll back code but cannot undo a destructive data migration.
Retained helper versions must remain readable/reusable by previous code as
documented. Never overwrite live revision files or terminate another client's
MCP session to switch code.

Publish compatible commits to public `main`, update SemVer and the synchronized
lockfile where appropriate, and never force-push published history. The hub
tracks a new commit SHA, not npm publication, release tags or release assets.
An already running server keeps its original revision until the client starts a
new process. Hub uninstall retains durable data and source configuration; new
revisions must tolerate reinstall with that retained data.

## Verification

Run from this repository:

```powershell
npm ci --include=dev --no-audit --no-fund
npm run build
node scripts/validate-hub.mjs --built
npm test
npm run test:health
npm run test:live
```

`validate-hub.mjs` is an independent strict source validator derived from the
hub's `catalog.rs` and `setup.rs` schema-1 rules. It validates unknown fields,
identity, runtime, install/launch bounds, environment prefix, setup references,
public-default restrictions and package/lock agreement. `--built` also verifies
the declared entrypoint exists. Its rejection tests use synthetic files in an
external temporary directory. It never calls a hub CLI, performs a network
request, changes client configuration, or admits the source to the catalog.
The Rust validators remain authoritative. The standard suite separately checks
parsers, transport failure/retry behavior and tool results. Health discovery
must be tested from an external temporary durable cwd with upstream access
blocked; live tests are separate evidence of observed upstream behavior.

Future hub admission must cover an isolated immutable-source install, compatible
and failed updates, cancellation before activation, rollback, uninstall/reinstall,
retained data/settings and enrolled client sync. Tests must use synthetic client
homes and an isolated hub root, never personal client settings. Until a separate
hub release admits `osvdev`, these lifecycle/desktop checks cannot establish
admission for this server. Use its direct Node stdio configuration in the interim.

Read-only integration references reviewed for this contract:

- [`docs/ADDING-MCPS.md`](https://github.com/Ximeeek/xim3k-hub/blob/main/docs/ADDING-MCPS.md): repository, startup, admission and maintenance contract.
- [`src-tauri/src/catalog.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/catalog.rs): strict manifest schema, compiled IDs and environment prefix checks.
- [`src-tauri/src/setup.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/setup.rs): setup profiles and save-time validation.
- [`src-tauri/src/manager.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/manager.rs): exact source download, locked build, activation, retained data and rollback.
- [`src-tauri/src/health.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/health.rs): durable cwd, effective environment and offline discovery limits.
- [`src-tauri/src/runtime.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/runtime.rs): runtime and package-manager provisioning.
- [`src-tauri/src/clients.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/clients.rs): stable launcher and enrollment/configuration ownership.
- [`src-tauri/src/mcp_usage.rs`](https://github.com/Ximeeek/xim3k-hub/blob/main/src-tauri/src/mcp_usage.rs): transparent protocol forwarding and discovery accounting.
- [`src/model.ts`](https://github.com/Ximeeek/xim3k-hub/blob/main/src/model.ts), [`src/App.tsx`](https://github.com/Ximeeek/xim3k-hub/blob/main/src/App.tsx), [`src/SourceLogo.tsx`](https://github.com/Ximeeek/xim3k-hub/blob/main/src/SourceLogo.tsx): frontend catalog, prefix, filters, source guidance and artwork.
- [`docs/COMPATIBILITY.md`](https://github.com/Ximeeek/xim3k-hub/blob/main/docs/COMPATIBILITY.md), [`docs/AUTOMATIC-CLIENT-SYNC.md`](https://github.com/Ximeeek/xim3k-hub/blob/main/docs/AUTOMATIC-CLIENT-SYNC.md), [`scripts/stackoverflow-admission-smoke.mjs`](https://github.com/Ximeeek/xim3k-hub/blob/main/scripts/stackoverflow-admission-smoke.mjs): lifecycle and client admission reference.

Adding the future source requires coordinated backend catalog/prefix metadata,
frontend catalog/filter/prefix metadata, source notes/artwork, fixtures with
explicit source lists/counts, documentation and a reviewed signed desktop release.
Client config adapters need no special OSV-specific change for this stdio server.
