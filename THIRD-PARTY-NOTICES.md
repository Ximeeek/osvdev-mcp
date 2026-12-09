# Third-party notices

The helper manager and Windows pinned installer adapt MIT-licensed work from
Ximeeek's `underc0de-mcp` and `stackoverflow-mcp`. Transport design was also
reviewed against `unknowcheats-mcp`.

- Copyright (c) 2026 Ximeeek, MIT. The MIT license text is retained in this
  repository's LICENSE. Adapted files carry source attribution in comments.
- Reviewed Underc0de revision:
  <https://github.com/Ximeeek/underc0de-mcp/tree/0f932f06f9cf047cf1c047aaf4ec31af45ad9fa3>.
- Reviewed UnknownCheats revision:
  <https://github.com/Ximeeek/unknowcheats-mcp/tree/0196bfb782677b2db8cca86edcf54fc47d462911>.
- Stack Overflow reference:
  <https://github.com/Ximeeek/stackoverflow-mcp>.

FlareSolverr is optional software obtained separately from its official release;
its own license and bundled browser/driver licenses continue to apply. Windows
v3.5.2 archive SHA-256:
`309ABD7C821546325AE6C509B40D969C5E39034BE2314D21B3F5E0517FEDA7A7`.
The Compose example pins the v3.5.2 image manifest by digest. No helper binaries,
browser binaries, personal profiles or cookies are shipped here.

OSV.dev website/API content is aggregated from original vulnerability providers.
This server's MIT license covers its software, not every retrieved advisory.
Preserve source/import/reference URLs, dates and applicable provider attribution.
Consult <https://google.github.io/osv.dev/data/> for source and license information.

Direct runtime dependencies are the MCP TypeScript SDK, Cheerio, Turndown and Zod.
Their package licenses are retained in installed distributions through npm;
package-lock.json pins their dependency graph. See their upstream repositories
for full license terms. Synthetic parser fixtures in tests are newly authored;
validation reports store bounded metadata and source identifiers, not full dumps.
