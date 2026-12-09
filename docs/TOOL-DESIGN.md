# OSV research surfaces and parser decisions

The server separates discovery from exact affected-version matching. OSV's native
website can search indexed package names and vulnerability identifiers with
ecosystem filtering, whereas the official API can match package versions,
package URLs and Git commits. No local string or generic SemVer comparison can
replace ecosystem-specific matching on OSV's server.

| Agent need | Source and interpretation |
| --- | --- |
| Discover records or browse recent publications | `https://osv.dev/list`, native `q`, `ecosystem` and returned `after` cursor. Current native pages contain 16 rows. Summary and package cells are source previews. |
| Continue a native search | Follow the returned next-page URL. Current OSV Go frontend requires a `Turbo-Frame` header when an `after` cursor is present. Without that header it redirects to page one. Preserve query filters and reject repeated cursors. |
| Read an exact vulnerability | `https://osv.dev/vulnerability/{id}`. Verify the displayed ID, retain UTC publication and modification times, severity vectors, relationships, package/range/commit evidence and reference URLs. |
| Recover complete machine-readable fields | `https://api.osv.dev/v1/vulns/{id}`. Validate ID and modification date, retain unknown schema extensions, and preserve source JSON separately from rendered HTML. |
| Decide whether a version or commit matches | Official `POST /v1/query`, with its native query and pagination semantics. A discovery result is not an affected-version verdict. |
| Check several package versions | Official `POST /v1/querybatch`, retaining each result's query association and partial coverage. Batch responses contain ID/modified projections, not full advisory records. |
| Inspect ecosystems | Homepage `.ecosystem-counts` includes live displayed counts. Native `/list` filter options can include additional ecosystems without counts; absent counts remain null. |
| Inspect provenance, remediation and relationships | Exact advisory reference URLs, related, alias, upstream and downstream fields. Links are inert source evidence; no referenced code or file executes. Upstream and downstream relationships do not assert aliases. |
| Understand service/API/schema behavior | Public HTML documentation at `https://google.github.io/osv.dev/` and `https://ossf.github.io/osv-schema/`. Article title and links remain attached to the fetched source. |
| Follow service changes | Public OSV blog HTML at `https://osv.dev/blog` and its original articles. Calendar publication dates are preserved without inventing original clock times. |

## Verified layouts

Live samples were read on 2026-12-09. These are observed layouts, not guarantees
that all future source documents use the same structure:

- Search uses `.vuln-table-rows`, `.vuln-table-row.mdc-data-table__row` and a
  `.next-page-button` URL. Genuine empty searches use `.no-results` with `No
  results`; missing rows without that marker are a parse error.
- Multi-package advisories group `.package-accordion` cards inside
  `.ecosystem-accordion`. Single-package records such as `OSV-2020-584` use
  `osv-tabs.vulnerability-packages` with `.package-header` and a sibling details
  grid. Both paths preserve affected range event order.
- A native `introduced: "0"` value is wrapped in `.tooltip`; only the
  `.tooltiptext` explanation is removed. The value `0` must survive.
- OSV blog lists use `.blog-entry`; articles use `.blog-post-page .post .content`.
  Official OSV documentation currently uses Just the Docs `#main-content main`;
  the schema site also exposes a readable main article.
- All 10 package identities, ranges, events, affected version sets and database
  metadata in `GHSA-jfh8-c2jp-5v3q` rendered HTML were compared with the official
  JSON record. Version display order differs and HTML timestamps can omit API
  fractional seconds; the two representations are never labeled identical.

## Coverage and output

Every bounded text window includes UTF-16 offsets, the total source character
count and a next offset. Windows never split a surrogate pair; a one-character
window can contain two UTF-16 units to preserve one astral character. Item
windows preserve local offsets independently of upstream page continuations.
Neither a bounded listing nor a no-result query establishes corpus-wide absence.

Unexpected source shapes fail explicitly. Challenge pages, empty application
shells, foreign identifiers, malformed event fields, unsafe continuation URLs
and changed query filters cannot become successful empty results. Official API
records retain schema fields not explicitly projected by the tools.

## Primary references

- Website and records: <https://osv.dev/>
- API documentation: <https://google.github.io/osv.dev/api/>
- Query endpoint: <https://google.github.io/osv.dev/post-v1-query/>
- Batch endpoint: <https://google.github.io/osv.dev/post-v1-querybatch/>
- Schema: <https://ossf.github.io/osv-schema/>
- Native website implementation:
  <https://github.com/google/osv.dev/blob/master/go/internal/website/list.go>

OSV's current public pages responded directly through Google Frontend. Parser
checks do not establish that any future verification challenge can always be
resolved, and no Cloudflare bypass claim follows from a successful HTTP read.
