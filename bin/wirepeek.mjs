#!/usr/bin/env node
/**
 * wirepeek CLI — Zero-config local HTTP/WebSocket traffic inspector,
 * replay proxy, and automatic OpenAPI 3.1 + TypeScript type generator.
 */

import fs from "node:fs";
import { WirepeekProxy, loadTrace } from "../src/proxy.mjs";
import { WirepeekUiServer } from "../src/ui-server.mjs";
import { generateOpenApi, generateTypeScriptTypes, toYaml } from "../src/schema-infer.mjs";
import { toHar } from "../src/exporters.mjs";
import { diffExchanges, formatDiffText } from "../src/diff.mjs";

const VERSION = "1.1.0";

const HELP = `wirepeek v${VERSION} — Zero-config local HTTP/WebSocket proxy & OpenAPI 3.1 generator

Usage:
  wirepeek proxy [--target <url>] [--port 8080] [--ui 3870] [--no-ui] [--record <trace.jsonl> [--record-secrets]]
  wirepeek openapi <trace.jsonl> [--format json|yaml] [--title <name>] [--out <file>]
  wirepeek types <trace.jsonl> [--out <file>]
  wirepeek har <trace.jsonl> [--redact] [--out <file>]
  wirepeek diff <a.json> <b.json> [--json]
  wirepeek --help | --version
`;

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === "-h") {
      flags.help = true;
    } else if (arg === "-v") {
      flags.version = true;
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function writeOutput(content, outPath) {
  if (outPath) {
    fs.writeFileSync(outPath, content, "utf8");
    console.error(`Wrote ${outPath} (${Buffer.byteLength(content)} bytes)`);
  } else {
    process.stdout.write(content);
  }
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const cmd = positional[0];

  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (!cmd || flags.help || cmd === "help") {
    console.log(HELP);
    return;
  }

  if (cmd === "proxy") {
    const port = Number(flags.port ?? 8080);
    const uiPort = Number(flags.ui ?? 3870);
    const target = typeof flags.target === "string" ? flags.target : null;
    const recordPath = typeof flags.record === "string" ? flags.record : null;

    const proxy = new WirepeekProxy({ target, port, recordPath, recordSecrets: Boolean(flags["record-secrets"]) });
    const proxyAddr = await proxy.listen();

    let ui = null;
    if (!flags["no-ui"]) {
      ui = new WirepeekUiServer(proxy, { port: uiPort });
      const uiAddr = await ui.listen();
      console.log(`wirepeek UI:    http://${uiAddr.host}:${uiAddr.port}`);
    }
    console.log(
      `wirepeek proxy: http://${proxyAddr.host}:${proxyAddr.port} -> ${target || "(explicit HTTP proxy mode)"}`
    );
    if (recordPath) {
      const note = flags["record-secrets"] ? "credentials kept, do not share this file" : "credentials masked";
      console.log(`recording to:   ${recordPath} (${note})`);
    }

    proxy.on("exchange", (ex) => {
      const tag = ex.kind === "websocket" ? "WS" : ex.method;
      console.log(`[${ex.response.status}] ${tag} ${ex.pathname} (${ex.timing.totalMs}ms)`);
    });

    const shutdown = async () => {
      if (ui) await ui.close();
      await proxy.close();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (cmd === "openapi") {
    const traceFile = positional[1];
    if (!traceFile) {
      console.error("Error: missing <trace.jsonl> argument.");
      process.exit(1);
    }
    const exchanges = loadTrace(traceFile);
    const spec = generateOpenApi(exchanges, {
      title: typeof flags.title === "string" ? flags.title : "Captured API",
    });
    const format = flags.format === "yaml" || (typeof flags.out === "string" && /\.ya?ml$/i.test(flags.out))
      ? "yaml"
      : "json";
    const out = format === "yaml" ? toYaml(spec) + "\n" : JSON.stringify(spec, null, 2) + "\n";
    writeOutput(out, typeof flags.out === "string" ? flags.out : null);
    return;
  }

  if (cmd === "types") {
    const traceFile = positional[1];
    if (!traceFile) {
      console.error("Error: missing <trace.jsonl> argument.");
      process.exit(1);
    }
    const exchanges = loadTrace(traceFile);
    const dts = generateTypeScriptTypes(exchanges);
    writeOutput(dts, typeof flags.out === "string" ? flags.out : null);
    return;
  }

  if (cmd === "har") {
    const traceFile = positional[1];
    if (!traceFile) {
      console.error("Error: missing <trace.jsonl> argument.");
      process.exit(1);
    }
    const exchanges = loadTrace(traceFile);
    const har = toHar(exchanges, { redact: Boolean(flags.redact) });
    writeOutput(JSON.stringify(har, null, 2) + "\n", typeof flags.out === "string" ? flags.out : null);
    return;
  }

  if (cmd === "diff") {
    const fileA = positional[1];
    const fileB = positional[2];
    if (!fileA || !fileB) {
      console.error("Error: wirepeek diff requires <a.json> <b.json>.");
      process.exit(1);
    }
    const a = loadTrace(fileA)[0];
    const b = loadTrace(fileB)[0];
    const result = diffExchanges(a, b);
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(formatDiffText(result));
    }
    return;
  }

  console.error(`Unknown command: ${cmd}\n`);
  console.log(HELP);
  process.exit(1);
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
