# Observed validation

Validation date: **2026-12-09**. These are bounded observations against live
sources; they are not a guarantee of future upstream availability or complete
vulnerability coverage. Machine-readable reports are committed beside this file.

| Check | Observed result |
| --- | --- |
| Locked clean install | `npm ci --include=dev --no-audit --no-fund` passed on Windows x64. |
| TypeScript check/build | Both passed with Node 24.18.1. |
| Automated tests | 57/57 passed on Node 24.18.1 and Node 22.21.1, Windows x64. |
| Protocol integration | MCP client/server test validates tools, resources, prompts and schema/error behavior without source access. |
| Offline raw stdio health | 23 unique tools; requested protocol 2024-11-05; 30898 stdout bytes; network fetch and child processes forcibly blocked; empty durable cwd untouched; clean stdin-close exit. Passed on Node 22 and 24. |
| Hub manifest/setup/lock checks | Strict standalone validator and rejection suite passed; exact built `dist/server.js` exists. |
| Repeated live stdio run | Two complete passes, 63 MCP tool calls; every assertion passed. See live-validation.json. |
| Real optional helper | Pinned FlareSolverr 3.5.2 prepared on Windows, native advisory and 16-row search rendered successfully. Owned helper cleanup completed. See helper-validation.json. |
| Dependency audit | `npm audit --omit=dev --audit-level=high` returned zero vulnerabilities at validation time. |
| Hub repository | Read-only inspection; `git status --porcelain` remained empty. Reviewed revision d8c5ac0a302eac44408c94ea6cc817be1b11c42e. |

The live MCP smoke tests assert native first page, local continuation with source
fingerprint, distinct page two through Turbo headers, genuine empty search,
ecosystems and suggestion shapes, exact advisory ID/aliases/body continuation,
all official affected fields, typed references and range boundaries, package and
purl agreement, commit matching, batch query association, independent version
queries, multi-advisory reading, original blog/docs/schema pages, missing-ID
errors, a real withdrawn record and its matching HTML/JSON withdrawal timestamp.

Stable sample anchors used at validation time:

- `GHSA-jfh8-c2jp-5v3q` / `CVE-2021-44228`, Log4j HTML and official JSON.
- Maven `org.apache.logging.log4j:log4j-core` version `2.14.1`: **8 matches**;
  equivalent versioned purl returned the same IDs.
- Commit `6879efc2c1596d11a6a6ad296f80063b558d5e0f`: includes `OSV-2020-484`.
- `OSV-2020-584`: single-package Git-range HTML layout.
- `GHSA-mxmg-3p7m-2ghr`: retained real withdrawal timestamp in HTML and JSON.
- Native search `log4j`: 16 rows on both first and second page, no overlap in
  that two-page sample.

Additional parser validation compared all 10 Log4j affected entries against the
official JSON: package identity, range type, repository/events, version sets and
database metadata matched. HTML display order for versions differs and rendered
timestamps can lose fractional seconds; the two sources retain separate method
and fetch-time metadata. Synthetic fixtures cover both current advisory layouts,
zero-introduced tooltips, unsafe/repeated cursors, malformed fields, changed
filters, foreign IDs, unresolved challenge documents and Unicode boundaries.

## Limits of this evidence

No live Cloudflare challenge occurred: OSV public HTML responded through Google
Frontend. The real helper smoke demonstrates rendered OSV access and pinned
helper preparation, not a successful live challenge solve. Mocked challenge
envelopes test fallback logic and reject unresolved/forged responses. No promise
is made that future upstream challenges can always be solved.

Helper-only native `after` continuation is explicitly unsupported because that
browser service cannot reliably supply OSV's required Turbo header. Direct HTTP
pagination was exercised successfully. Official JSON APIs, suggestions and docs
indexes use HTTP regardless of HTML transport mode.

The hub does not yet admit `osvdev` in its compiled catalog. No source-side test
can demonstrate hub desktop installation, update/rollback, client enrollment or
catalog admission under that constraint. This implementation does not modify
the hub or personal client settings. The standalone schema validator mirrors
reviewed rules; the original Rust validator remains authoritative.

CI defines Node 22/24 builds on Windows/Linux. Hosted CI results are separate
from the local Windows observations recorded here. Live source tests are
explicitly invoked, not a required installation/discovery dependency.

## Reproduce

```sh
npm ci --include=dev --no-audit --no-fund
npm run check
npm run build
npm test
npm run check:hub
npm run test:health
node scripts/live-smoke.mjs --output docs/live-validation.json
```

Deliberate optional helper run (can download the pinned Windows release):

```sh
node scripts/helper-smoke.mjs --output docs/helper-validation.json
```

Do not put personal paths, cookies, helper output, secrets, downloaded binaries
or full vulnerability databases into validation reports. Commit exact source
URLs, bounded coverage and limitations together with any updated evidence.
