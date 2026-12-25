# wirepeek

[![CI](https://github.com/AI-GrandFather/wirepeek/actions/workflows/ci.yml/badge.svg)](https://github.com/AI-GrandFather/wirepeek/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-config local HTTP/WebSocket traffic inspector, replay proxy, and automatic **OpenAPI 3.1 + TypeScript** generator.

Zero external npm dependencies. Node.js 20+ built-ins only. Works 100% offline.

![Terminal demo of wirepeek](docs/demo.svg)

Run it without cloning or installing (Node.js 20 or newer):

```bash
npx github:AI-GrandFather/wirepeek types trace.jsonl
```

[What changed in the latest version](CHANGELOG.md)

## Why wirepeek

When you debug or reverse-engineer an API, you usually stitch together three tools: a proxy to inspect traffic, a script to scrub tokens before sharing a HAR, and manual typing to write an OpenAPI spec or TypeScript interfaces. `wirepeek` puts all of it in one lightweight CLI:

- **HTTP Reverse & Forward Proxy**: Intercepts requests/responses with `gzip`/`deflate`/`br` decompression, TTFB + total latency timing, and JSONL trace recording.
- **RFC 6455 WebSocket Frame Inspector**: Proxies raw TCP `Upgrade` connections and parses bidirectional text, binary, ping, pong, and close frames (including 4-byte XOR unmasking and TCP fragmentation).
- **Automatic OpenAPI 3.1.0 & TypeScript Inference**: Collapses numeric IDs, UUIDs, Mongo ObjectIDs, and hex hashes into `{id}` path parameters, merges multiple JSON samples into nullable/optional/union schemas, detects `uuid`, `date-time`, `email`, and `uri` formats, and emits valid OpenAPI 3.1 JSON/YAML + TypeScript interfaces.
- **Live Browser Inspector (Zero-CDN)**: Local UI at `http://localhost:3870` streamed over Server-Sent Events (SSE) with method/status/text filtering, pretty JSON & WS frame viewer, **Replay & Mutate** with instant structural diff, and one-click exports.
- **Configurable Secret/PII Redactor**: Scrubs `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, Bearer tokens, JWTs, emails, and Luhn-valid credit card numbers before exporting HAR 1.2 or code snippets.
- **Exporters & Diff Engine**: Export any exchange as `curl`, JS `fetch()`, Python `requests`, or **HAR 1.2**, and run structural JSON/header/status diffs between exchanges.

## Quick Start

```bash
# Run directly with Node 20+ (no npm install required)
node bin/wirepeek.mjs proxy --target http://localhost:3000 --port 8080 --ui 3870

# Or install globally from this repo
npm link
wirepeek proxy --target http://localhost:3000 --record trace.jsonl
```

Point your client, app, or `curl` at `http://127.0.0.1:8080` and open the live inspector at `http://127.0.0.1:3870`.

## CLI Commands

```bash
# 1. Reverse proxy with live UI and JSONL trace recording
wirepeek proxy --target http://localhost:3000 --port 8080 --ui 3870 --record trace.jsonl

# Recorded traces have passwords, tokens and cookies masked. To keep them (do not share the file):
wirepeek proxy --target http://localhost:3000 --record trace.jsonl --record-secrets

# 2. Explicit HTTP proxy mode (routes absolute URLs)
wirepeek proxy --port 8080

# 3. Generate OpenAPI 3.1.0 spec (JSON or YAML) from recorded traffic
wirepeek openapi trace.jsonl --format yaml --title "My API" --out openapi.yaml
wirepeek openapi trace.jsonl --out openapi.json

# 4. Generate TypeScript interfaces from recorded traffic
wirepeek types trace.jsonl --out api.d.ts

# 5. Export redacted HAR 1.2 archive
wirepeek har trace.jsonl --redact --out trace.har

# 6. Structurally diff two captured exchanges
wirepeek diff before.json after.json
wirepeek diff before.json after.json --json
```

## Programmatic API

```js
import { WirepeekProxy } from "wirepeek/proxy";
import { WirepeekUiServer } from "wirepeek/ui-server";
import { generateOpenApi, generateTypeScriptTypes } from "wirepeek/schema-infer";
import { toHar, toCurl } from "wirepeek/exporters";
import { diffExchanges } from "wirepeek/diff";

const proxy = new WirepeekProxy({ target: "http://127.0.0.1:3000", port: 8080 });
await proxy.listen();

const ui = new WirepeekUiServer(proxy, { port: 3870 });
await ui.listen();
```

## Architecture

| Module | Responsibility |
| --- | --- |
| `src/proxy.mjs` | HTTP/HTTPS reverse & forward proxy, zlib decompression, timing, JSONL recording, replay, RFC 6455 WebSocket upgrade + frame parser |
| `src/redactor.mjs` | Header, query, JSON key, Bearer/JWT/email/Luhn-card redaction |
| `src/schema-infer.mjs` | Path ID parameterization, recursive JSON Schema 2020-12 merger, OpenAPI 3.1.0 JSON/YAML emitter, TypeScript interface generator |
| `src/exporters.mjs` | Shell-escaped `curl`, JS `fetch()`, Python `requests`, and HAR 1.2 archive exporter |
| `src/diff.mjs` | Recursive JSON, case-insensitive header, status, and timing diff engine |
| `src/ui-server.mjs` | Zero-CDN browser inspector UI + SSE stream + Replay/Diff/Export REST API |
| `bin/wirepeek.mjs` | CLI entrypoint |

## Verification

```bash
npm test
```

The test suite spins up a real local mock API server (JSON endpoints, numeric/UUID/ObjectID/hex paths, gzip responses, and a real RFC 6455 WebSocket echo endpoint), routes traffic through `wirepeek`, and verifies every module and CLI command end-to-end.

## License

MIT © 2026 [Mian Muhammad Athar](https://atharbuilds.com)
