Built by Olivia — https://discord.gg/ojailbreaks

# osvdev-mcp

A read-only Model Context Protocol server for OSV.dev. Native public HTML supplies
search, advisory reading, ecosystem discovery, and related evidence. The official
OSV API supplies exact package-version, package URL, Git commit, and batch matching;
HTML discovery is not a substitute for those matching semantics.

Requires Node.js 22 or newer. Startup and tool discovery are offline and keyless.
The server uses stdio with JSON-RPC messages only on stdout.

```sh
npm ci
npm run build
node dist/server.js
```

This repository targets xim3k hub manifest schema 1, stable ID `osvdev`, and
environment prefix `OSVDEV_`. A future hub catalog addition and desktop release
are required before its UI can install this new source. The hub repository is
not part of this change.
