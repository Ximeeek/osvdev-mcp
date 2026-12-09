# Contributing

Use Node 22 or 24. Install with `npm ci --include=dev --no-audit --no-fund` and run
the build, unit tests, hub validator and offline health check before committing.
Run bounded live tests when changing source routes, selectors, API semantics or
continuations. Helper recovery changes also need the explicit helper smoke;
record honestly whether a real challenge was encountered.

Keep source data/code/links inert, output bounded and continuations recoverable.
Test behavior rather than implementation details: malformed source responses,
rate limits, missing/withdrawn records, query association, canonical redirects,
pagination and cancellation matter. Access failures must not become empty data.

Use focused Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `chore:`).
Separate transport/parser/tool/integration changes when they can be reviewed
independently. Never include secrets, profiles, downloaded helpers, node_modules,
generated dist, local caches or personal client configuration. Update package
version and lockfile together for later releases; never force-push public history.

Maintain stable `osvdev` identity, `OSVDEV_` settings and documented tool/input
meanings. Breaking runtime/credential/state/schema changes require coordinated
hub work. The previous revision must remain compatible with retained durable
state. Read HUB-COMPATIBILITY.md before changing manifests or setup profiles.

The hub repository is a separate project. Do not edit it or personal client
settings as a side effect of tests. Source validation is not proof of catalog
admission, desktop install/update/rollback or live client enrollment.
