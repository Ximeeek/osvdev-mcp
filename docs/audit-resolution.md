# OSV audit repair record

Release **1.0.1**, 9 December 2026. Both assigned findings from
`MCP-VULNERABILITY-SOURCES-AUDIT-2026-12-09.md` are repaired; none remains open.

| Finding | Repair | Regression |
| --- | --- | --- |
| F-01 | Measure final encoded UTF-8 JSON-RPC bytes, escaped text plus structured content, request ID/newline and headroom. Oversized data and error details return compact `RESULT_TOO_LARGE`. | Quotes, backslashes, controls, non-ASCII text, successful near-boundary responses and oversized source errors through real MCP handlers. |
| F-05 | Malformed source URL encoding returns sanitized `PARSE_ERROR`; malformed caller URL encoding returns `INVALID_INPUT`. Invalid identity/separator links remain rejected. | Search and relationship paths test invalid percent syntax, truncated UTF-8, separators and valid encoded IDs. |

Helper installation also gained transactional rollback/cleanup fault coverage,
startup failure cleanup and explicit unsupported-platform tests. State markers,
stable `osvdev` identity, environment meanings, schemas and launch remain
compatible. No hub, shared helper or original audit evidence was changed.

Actual Windows x64 Node **22.24.0** and **24.18.1** clean Git-archive installs
passed frozen `npm ci`, check, build, **114/114 tests**, strict hub validation
and offline stdio health (23 tools). Source ZIP/expanded sizes were
142,878/447,569 bytes. [Node 22 evidence](audit-clean-node22.json) and
[Node 24 evidence](audit-clean-node24.json) identify the exact tested revision.

[HTTP stdio evidence](audit-http-live.json) records **32 successful calls**;
[isolated real helper matrix](audit-helper-live.json) records **11 successful
checks**, including actual MCP `prepare_access`, warm reuse, exact advisory,
native listing, retained-install restart and endpoint/directory cleanup. The
pinned release archive was reused read-only, with a fresh isolated runtime and
profile; no source challenge was observed. The initial successful helper run is
retained separately.

[Real hub forwarding evidence](audit-hub-relay.json) records nine successful
boundary calls through the unchanged pinned Rust relay, byte-identical frames
and a usable session after oversized-result errors. See
[reproduction details](AUDIT-HUB-RELAY.md). The actual runtime limit is 32 MiB;
2 MiB is the discovery line limit. OSV retains a conservative <2 MiB tool limit.

All 23 tools, the guide resource and research prompt have strict protocol
regressions. Four primary OSV records retain provenance and exercise Maven,
PyPI, npm/RubyGems, withdrawal, complete affected-record reconstruction,
disjoint ranges and fixed versus last-affected/limit semantics.

The hub remains read-only at `da076fdd12cfa8412f828d5301a9c3a8d9fe939a` and
does not yet admit `osvdev`. Source compatibility and real relay forwarding
are verified; desktop catalog/lifecycle admission is not claimed. CI's Linux
matrix was not executed remotely. Controlled installer fault tests do not claim
physical disk/ACL exhaustion. Bounded live successes do not prove statistical
availability or future challenge solving. Audit-rejected OSV cooldown behavior
and NVD's unknown solver status remain intact.

Run `npm test`, `npm run check:hub`, `npm run test:health`, or
`npm run test:clean`. Changes are focused Conventional Commits, local and
unpushed. The cross-source finding map is in
`githubadvisories-mcp/docs/audit-resolution.md` in the adjacent checkout.
