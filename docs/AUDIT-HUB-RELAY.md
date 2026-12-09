# Pinned hub forwarding verification

The vulnerability-source audit's real forwarding test is implemented in the
GitHub Advisories MCP's
[`scripts/audit-hub-relay.mjs`](https://github.com/Ximeeek/githubadvisories-mcp/blob/main/scripts/audit-hub-relay.mjs).
Run it against this built checkout with `--repository /absolute/path/to/osvdev-mcp`.
It requires Rust/Cargo only for this optional test and leaves the hub untouched.

The preserved result is [audit-hub-relay.json](audit-hub-relay.json). The probe
executes xim3k-hub's unchanged pinned Rust relay, its original IO primitives and
the OSV server's actual registered MCP handlers over SDK stdio. A minimal catalog
adapter supplies a synthetic already-admitted `reddit` session; this is **relay
integration**, not OSV catalog admission, desktop or installation lifecycle
verification. Deterministic injected payloads and blocked source networking keep
it independent from current public advisory size or availability.

The current runtime relay permits 32 MiB frames; 2 MiB is the separate health
discovery line ceiling. OSV conservatively bounds tool responses below 2 MiB.
Near-limit escaping, the original audit counterexample, UTF-8/control characters,
oversized errors, post-error calls, byte-identical forwarding and EOF cleanup
are asserted explicitly. Evidence records exact hub/source/compiled hashes and
runtime versions. Temporary compilation/session files are cleaned afterward.
