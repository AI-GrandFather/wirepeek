import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";
import zlib from "node:zlib";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

import { WirepeekProxy, WebSocketFrameParser, loadTrace } from "../src/proxy.mjs";
import { WirepeekUiServer } from "../src/ui-server.mjs";
import { redactExchange, redactString, isLuhnValid } from "../src/redactor.mjs";
import {
  normalizePath,
  inferSchemaFromValue,
  mergeSchemas,
  generateOpenApi,
  generateTypeScriptTypes,
  toYaml,
} from "../src/schema-infer.mjs";
import { toCurl, toFetch, toPythonRequests, toHar } from "../src/exporters.mjs";
import { diffExchanges, diffJson, formatDiffText } from "../src/diff.mjs";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/** Build a raw RFC 6455 WebSocket frame (masked for client, unmasked for server). */
function buildWsFrame({ opcode = 0x1, payload = Buffer.alloc(0), fin = true, masked = false }) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(payload, "utf8");
  const len = data.length;
  let headerLen = 2;
  if (len >= 126 && len <= 65535) headerLen += 2;
  else if (len > 65535) headerLen += 8;

  const maskBytes = masked ? crypto.randomBytes(4) : Buffer.alloc(0);
  const frame = Buffer.alloc(headerLen + maskBytes.length + len);
  frame[0] = (fin ? 0x80 : 0) | (opcode & 0x0f);

  let offset = 2;
  if (len < 126) {
    frame[1] = (masked ? 0x80 : 0) | len;
  } else if (len <= 65535) {
    frame[1] = (masked ? 0x80 : 0) | 126;
    frame.writeUInt16BE(len, 2);
    offset = 4;
  } else {
    frame[1] = (masked ? 0x80 : 0) | 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
    offset = 10;
  }

  if (masked) {
    maskBytes.copy(frame, offset);
    offset += 4;
    for (let i = 0; i < len; i++) {
      frame[offset + i] = data[i] ^ maskBytes[i & 3];
    }
  } else {
    data.copy(frame, offset);
  }
  return frame;
}

/** Simple HTTP request helper returning { status, headers, body, raw }. */
function httpReq({ host = "127.0.0.1", port, method = "GET", path: reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const raw = Buffer.concat(chunks);
        resolve({ status: res.statusCode, headers: res.headers, raw, body: raw.toString("utf8") });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

/** Spin up a real local mock API server with JSON endpoints, gzip, secrets, and RFC 6455 WS echo. */
function createMockApiServer() {
  const sockets = new Set();
  let orderSeq = 100;

  const server = http.createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");

      if (req.method === "GET" && u.pathname.startsWith("/api/users/")) {
        const id = u.pathname.split("/").pop();
        const includeMeta = u.searchParams.get("verbose") === "true";
        const isFirst = id === "42";
        const payload = {
          id: /^\d+$/.test(id) ? Number(id) : id,
          uuid: "550e8400-e29b-41d4-a716-446655440000",
          email: "dev@atharbuilds.com",
          website: "https://atharbuilds.com",
          createdAt: "2026-12-25T12:00:00.000Z",
          nickname: isFirst ? null : "eggbot",
          score: isFirst ? 10 : 12.5,
          tags: isFirst ? ["indie", "ios"] : ["b2b"],
          ...(includeMeta ? { role: "admin" } : {}),
        };
        res.writeHead(200, { "content-type": "application/json", "x-mock": "users" });
        res.end(JSON.stringify(payload));
        return;
      }

      if (req.method === "POST" && u.pathname === "/api/orders") {
        const input = JSON.parse(bodyStr || "{}");
        orderSeq += 1;
        const result = {
          orderId: orderSeq,
          item: input.item || "unknown",
          qty: input.qty ?? 1,
          status: input.priority ? "expedited" : "queued",
        };
        res.writeHead(201, { "content-type": "application/json", "x-order-mode": result.status });
        res.end(JSON.stringify(result));
        return;
      }

      if (req.method === "GET" && u.pathname === "/api/compressed") {
        const gz = zlib.gzipSync(Buffer.from(JSON.stringify({ compressed: true, engine: "zlib", items: [1, 2, 3] })));
        res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
        res.end(gz);
        return;
      }

      if (req.method === "GET" && u.pathname === "/api/secret") {
        const fakeJwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        res.writeHead(200, {
          "content-type": "application/json",
          "set-cookie": "session_id=supersecretcookie; HttpOnly",
          "x-api-key": "sk_live_987654321",
        });
        res.end(
          JSON.stringify({
            userEmail: "founder@atharbuilds.com",
            jwt: fakeJwt,
            card: "4111-1111-1111-1111",
            safeNumber: "12345678901234",
            password: "hunter2password",
          })
        );
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not found" }));
    });
  });

  server.on("connection", (sock) => {
    sockets.add(sock);
    sock.on("close", () => sockets.delete(sock));
  });

  // Real RFC 6455 WebSocket echo endpoint on /ws/echo
  server.on("upgrade", (req, socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    if (req.url !== "/ws/echo") {
      socket.destroy();
      return;
    }
    const key = req.headers["sec-websocket-key"];
    const accept = crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n")
    );

    const parser = new WebSocketFrameParser("client->server", (frame) => {
      if (frame.opcode === 0x1) {
        socket.write(buildWsFrame({ opcode: 0x1, payload: `echo:${frame.payload}`, masked: false }));
      } else if (frame.opcode === 0x9) {
        socket.write(buildWsFrame({ opcode: 0xa, payload: frame.payload, masked: false }));
      } else if (frame.opcode === 0x8) {
        const closePayload = Buffer.alloc(2 + Buffer.byteLength("bye"));
        closePayload.writeUInt16BE(1000, 0);
        closePayload.write("bye", 2, "utf8");
        socket.write(buildWsFrame({ opcode: 0x8, payload: closePayload, masked: false }));
        socket.end();
      }
    });

    socket.on("data", (chunk) => parser.push(chunk));
  });

  return {
    server,
    listen: () =>
      new Promise((resolve) => {
        server.listen(0, "127.0.0.1", () => resolve(server.address().port));
      }),
    close: () => {
      for (const s of sockets) s.destroy();
      sockets.clear();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL  ${name}`);
    console.error("   ", err.stack || err.message);
  }
}

async function run() {
  console.log("Running wirepeek end-to-end test suite...\n");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wirepeek-test-"));
  const traceFile = path.join(tmpDir, "trace.jsonl");

  const mock = createMockApiServer();
  const mockPort = await mock.listen();

  const proxy = new WirepeekProxy({
    target: `http://127.0.0.1:${mockPort}`,
    port: 0,
    recordPath: traceFile,
  });
  const { port: proxyPort } = await proxy.listen();

  const forwardProxy = new WirepeekProxy({ target: null, port: 0 });
  const { port: forwardPort } = await forwardProxy.listen();

  const ui = new WirepeekUiServer(proxy, { port: 0 });
  const { port: uiPort } = await ui.listen();

  try {
    await test("1. Reverse proxy captures GET/POST, query params, headers, JSON, and timing", async () => {
      const r1 = await httpReq({
        port: proxyPort,
        path: "/api/users/42?verbose=true&limit=10",
        headers: { authorization: "Bearer secret_token_123456" },
      });
      assert.equal(r1.status, 200);
      assert.equal(JSON.parse(r1.body).id, 42);

      const r2 = await httpReq({
        port: proxyPort,
        path: "/api/users/550e8400-e29b-41d4-a716-446655440000?limit=20",
      });
      assert.equal(r2.status, 200);

      const r3 = await httpReq({
        port: proxyPort,
        path: "/api/users/507f1f77bcf86cd799439011",
      });
      assert.equal(r3.status, 200);

      const r4 = await httpReq({
        port: proxyPort,
        method: "POST",
        path: "/api/orders",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ item: "widget", qty: 2, priority: false }),
      });
      assert.equal(r4.status, 201);
      assert.equal(JSON.parse(r4.body).status, "queued");

      assert.equal(proxy.exchanges.length, 4);
      const ex0 = proxy.exchanges[0];
      assert.equal(ex0.normalizedPath, "/api/users/{id}");
      assert.equal(ex0.query.verbose, "true");
      assert.ok(ex0.timing.ttfbMs >= 0 && ex0.timing.totalMs >= ex0.timing.ttfbMs);
      assert.equal(ex0.response.json.id, 42);
    });

    await test("2. Reverse proxy transparently forwards gzip and decompresses body for inspection", async () => {
      const r = await httpReq({ port: proxyPort, path: "/api/compressed" });
      assert.equal(r.status, 200);
      assert.equal(r.headers["content-encoding"], "gzip");
      // Client still received valid gzip bytes
      const clientDecoded = JSON.parse(zlib.gunzipSync(r.raw).toString("utf8"));
      assert.equal(clientDecoded.compressed, true);

      const ex = proxy.exchanges[proxy.exchanges.length - 1];
      assert.equal(ex.response.json.engine, "zlib");
      assert.deepEqual(ex.response.json.items, [1, 2, 3]);
      assert.ok(ex.response.compressedSize > 0 && ex.response.bodySize > 0);
    });

    await test("3. Explicit HTTP forward-proxy mode routes absolute request-target URLs", async () => {
      const absUrl = `http://127.0.0.1:${mockPort}/api/users/99`;
      const r = await httpReq({ port: forwardPort, path: absUrl });
      assert.equal(r.status, 200);
      assert.equal(JSON.parse(r.body).id, 99);
      assert.equal(forwardProxy.exchanges.length, 1);
      assert.equal(forwardProxy.exchanges[0].normalizedPath, "/api/users/{id}");
    });

    await test("4. Real WebSocket upgrade proxy captures bidirectional RFC 6455 frames (text, ping/pong, close)", async () => {
      const wsResult = await new Promise((resolve, reject) => {
        const sock = net.connect({ host: "127.0.0.1", port: proxyPort });
        const key = crypto.randomBytes(16).toString("base64");
        let upgraded = false;
        let buf = Buffer.alloc(0);
        const received = [];

        const clientSideParser = new WebSocketFrameParser("server->client", (f) => {
          received.push(f);
          if (f.opcode === 0x1) {
            // Send ping after echo
            sock.write(buildWsFrame({ opcode: 0x9, payload: "hi", masked: true }));
          } else if (f.opcode === 0xa) {
            // Send close frame (1000 normal closure)
            const cp = Buffer.alloc(2);
            cp.writeUInt16BE(1000, 0);
            sock.write(buildWsFrame({ opcode: 0x8, payload: cp, masked: true }));
          } else if (f.opcode === 0x8) {
            sock.end();
            resolve(received);
          }
        });

        sock.on("connect", () => {
          sock.write(
            [
              "GET /ws/echo HTTP/1.1",
              `Host: 127.0.0.1:${proxyPort}`,
              "Upgrade: websocket",
              "Connection: Upgrade",
              `Sec-WebSocket-Key: ${key}`,
              "Sec-WebSocket-Version: 13",
              "",
              "",
            ].join("\r\n")
          );
        });

        sock.on("data", (chunk) => {
          if (!upgraded) {
            buf = Buffer.concat([buf, chunk]);
            const idx = buf.indexOf("\r\n\r\n");
            if (idx !== -1) {
              upgraded = true;
              const header = buf.subarray(0, idx).toString("latin1");
              assert.ok(header.includes("101 Switching Protocols"));
              const rem = buf.subarray(idx + 4);
              if (rem.length > 0) clientSideParser.push(rem);
              // Send masked text frame
              sock.write(buildWsFrame({ opcode: 0x1, payload: "hello wirepeek", masked: true }));
            }
          } else {
            clientSideParser.push(chunk);
          }
        });
        sock.on("error", reject);
      });

      // Give proxy close event a tick to settle
      await new Promise((r) => setTimeout(r, 25));

      assert.ok(wsResult.some((f) => f.opcodeName === "text" && f.payload === "echo:hello wirepeek"));
      assert.ok(wsResult.some((f) => f.opcodeName === "pong" && f.payload === "hi"));
      assert.ok(wsResult.some((f) => f.opcodeName === "close" && f.closeCode === 1000));

      const wsEx = proxy.exchanges.find((e) => e.kind === "websocket");
      assert.ok(wsEx, "WebSocket exchange should be recorded");
      assert.equal(wsEx.response.status, 101);
      assert.ok(wsEx.wsFrames.some((f) => f.direction === "client->server" && f.payload === "hello wirepeek"));
      assert.ok(wsEx.wsFrames.some((f) => f.direction === "server->client" && f.payload === "echo:hello wirepeek"));
      assert.ok(wsEx.wsFrames.some((f) => f.opcodeName === "ping"));
      assert.ok(wsEx.wsFrames.some((f) => f.opcodeName === "pong"));
      assert.ok(wsEx.wsFrames.some((f) => f.opcodeName === "close" && f.closeCode === 1000));
    });

    await test("5. WebSocketFrameParser handles fragmented TCP chunks and 16-bit extended payloads", async () => {
      const frames = [];
      const parser = new WebSocketFrameParser("client->server", (f) => frames.push(f));
      const bigText = "A".repeat(300); // > 125 bytes -> 16-bit extended length
      const f1 = buildWsFrame({ opcode: 0x1, payload: bigText, masked: true });
      const f2 = buildWsFrame({ opcode: 0x2, payload: Buffer.from([1, 2, 3, 4]), masked: true });
      const combined = Buffer.concat([f1, f2]);

      // Push 3 bytes at a time to simulate extreme TCP fragmentation
      for (let i = 0; i < combined.length; i += 3) {
        parser.push(combined.subarray(i, i + 3));
      }

      assert.equal(frames.length, 2);
      assert.equal(frames[0].opcodeName, "text");
      assert.equal(frames[0].payload, bigText);
      assert.equal(frames[1].opcodeName, "binary");
      assert.equal(frames[1].payload, Buffer.from([1, 2, 3, 4]).toString("base64"));
    });

    await test("6. Secret & PII redactor scrubs headers, query params, JWTs, emails, and Luhn cards", async () => {
      const r = await httpReq({
        port: proxyPort,
        path: "/api/secret?api_key=topsecret&page=2",
        headers: {
          authorization: "Bearer my_live_bearer_token_999",
          cookie: "sid=abc123",
          "x-api-key": "key_live_xyz",
        },
      });
      assert.equal(r.status, 200);
      const rawEx = proxy.exchanges[proxy.exchanges.length - 1];
      const clean = redactExchange(rawEx);

      assert.equal(clean.request.headers.authorization, "Bearer [REDACTED]");
      assert.equal(clean.request.headers.cookie, "[REDACTED]");
      assert.equal(clean.request.headers["x-api-key"], "[REDACTED]");
      assert.deepEqual(clean.response.headers["set-cookie"], ["[REDACTED]"]);
      assert.equal(clean.response.headers["x-api-key"], "[REDACTED]");
      assert.equal(clean.query.api_key, "[REDACTED]");
      assert.equal(clean.query.page, "2");
      assert.ok(clean.url.includes("api_key=%5BREDACTED%5D"));

      assert.equal(clean.response.json.userEmail, "[REDACTED_EMAIL]");
      assert.equal(clean.response.json.jwt, "[REDACTED_JWT]");
      assert.equal(clean.response.json.card, "[REDACTED_CARD]");
      assert.equal(clean.response.json.password, "[REDACTED]");
      // Non-Luhn numeric string should NOT be falsely redacted
      assert.equal(isLuhnValid("12345678901234"), false);
      assert.equal(clean.response.json.safeNumber, "12345678901234");
      assert.equal(redactString("Bearer tok_123456789"), "Bearer [REDACTED]");
    });

    await test("6b. Recorded traces mask credentials, keep JSON types, and are owner-only", async () => {
      const recorded = fs.readFileSync(traceFile, "utf8");
      for (const secret of ["topsecret", "my_live_bearer_token_999", "sid=abc123", "key_live_xyz"]) {
        assert.ok(!recorded.includes(secret), `trace file leaked ${secret}`);
      }
      if (process.platform !== "win32") {
        assert.equal(fs.statSync(traceFile).mode & 0o077, 0, "trace file must not be readable by others");
      }
      const base = { url: "http://x.test/login", query: {}, response: { headers: {} } };
      const json = redactExchange({ ...base, request: { headers: {}, json: { token: null, secret: 42, password: "p" } } });
      assert.deepEqual(json.request.json, { token: null, secret: 0, password: "[REDACTED]" });
      const form = redactExchange({ ...base, request: {
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        bodyEncoding: "utf8", body: "user=ann&password=hunter2&client_secret=abc",
      } });
      assert.equal(form.request.body, "user=ann&password=[REDACTED]&client_secret=[REDACTED]");
    });

    await test("7. Path parameterization collapses numeric, UUID, Mongo ObjectID, and hex hashes", async () => {
      assert.equal(normalizePath("/api/users/42").template, "/api/users/{id}");
      assert.equal(normalizePath("/api/users/550e8400-e29b-41d4-a716-446655440000").template, "/api/users/{id}");
      assert.equal(normalizePath("/api/users/507f1f77bcf86cd799439011").template, "/api/users/{id}");
      assert.equal(normalizePath("/api/commits/a1b2c3d4e5f60718293a4b5c6d7e8f90").template, "/api/commits/{id}");
      assert.equal(normalizePath("/api/orgs/12/members/99").template, "/api/orgs/{id}/members/{id2}");
      assert.equal(normalizePath("/api/feed/cafe").template, "/api/feed/cafe");
    });

    await test("8. OpenAPI 3.1.0 & TypeScript inference merges optional, nullable, formats, and widens number", async () => {
      const spec = generateOpenApi(proxy.exchanges, { title: "Mock API" });
      assert.equal(spec.openapi, "3.1.0");
      assert.ok(spec.paths["/api/users/{id}"]?.get, "Users endpoint should be grouped under /api/users/{id}");

      const userGet = spec.paths["/api/users/{id}"].get;
      const userSchema = userGet.responses["200"].content["application/json"].schema;

      assert.equal(userSchema.properties.uuid.format, "uuid");
      assert.equal(userSchema.properties.email.format, "email");
      assert.equal(userSchema.properties.website.format, "uri");
      assert.equal(userSchema.properties.createdAt.format, "date-time");
      // nickname was null in sample 1, string in sample 2 -> ["string", "null"]
      assert.deepEqual(userSchema.properties.nickname.type, ["string", "null"]);
      // score was 10 (integer) in sample 1, 12.5 (number) in sample 2 -> number
      assert.equal(userSchema.properties.score.type, "number");
      // role only appeared when verbose=true -> optional (not in required)
      assert.ok("role" in userSchema.properties);
      assert.ok(!userSchema.required.includes("role"));
      assert.ok(userSchema.required.includes("email"));

      // YAML serialization
      const yaml = toYaml(spec);
      assert.ok(yaml.includes("openapi: 3.1.0"));
      assert.ok(yaml.includes('"/api/users/{id}":'));

      // TypeScript generation
      const ts = generateTypeScriptTypes(proxy.exchanges);
      assert.ok(ts.includes("export interface GetApiUsersByIdResponse200"));
      assert.ok(ts.includes("nickname: string | null;"));
      assert.ok(ts.includes("role?: string;"));
      assert.ok(ts.includes("export interface ApiEndpoints"));

      // Direct mergeSchemas union test
      const merged = mergeSchemas(inferSchemaFromValue({ a: 1 }), inferSchemaFromValue({ a: "one", b: true }));
      assert.deepEqual(merged.properties.a.type, ["integer", "string"]);
      assert.ok(!merged.required.includes("b"));
    });

    await test("9. Exporters produce valid curl, JS fetch, Python requests, and redacted HAR 1.2", async () => {
      const secretEx = proxy.exchanges.find((e) => e.pathname === "/api/secret");
      const postEx = proxy.exchanges.find((e) => e.method === "POST");

      const curl = toCurl(secretEx, { redact: true });
      assert.ok(curl.startsWith("curl "));
      assert.ok(curl.includes("Bearer [REDACTED]"));
      assert.ok(!curl.includes("my_live_bearer_token_999"));

      const fetchCode = toFetch(postEx, { redact: true });
      assert.ok(fetchCode.includes("await fetch("));
      assert.ok(fetchCode.includes('"method": "POST"') || fetchCode.includes('method: "POST"'));

      const pyCode = toPythonRequests(postEx, { redact: true });
      assert.ok(pyCode.includes("import requests"));
      assert.ok(pyCode.includes("requests.post("));
      assert.ok(pyCode.includes("False"));

      const har = toHar(proxy.exchanges, { redact: true });
      assert.equal(har.log.version, "1.2");
      assert.equal(har.log.creator.name, "wirepeek");
      assert.ok(har.log.entries.length >= 5);
      const harSecret = har.log.entries.find((e) => e.request.url.includes("/api/secret"));
      assert.ok(!JSON.stringify(harSecret).includes("my_live_bearer_token_999"));
      assert.ok(!JSON.stringify(harSecret).includes("founder@atharbuilds.com"));
    });

    await test("10. Replay & structural diff engine compares original vs mutated replay", async () => {
      const origPost = proxy.exchanges.find((e) => e.method === "POST" && e.pathname === "/api/orders");
      const replayed = await proxy.replayExchange(origPost, {
        body: JSON.stringify({ item: "widget", qty: 5, priority: true }),
      });
      assert.equal(replayed.replayedFrom, origPost.id);
      assert.equal(replayed.response.json.status, "expedited");

      const diff = diffExchanges(origPost, replayed);
      assert.equal(diff.identical, false);
      assert.ok(diff.bodyChanges.some((c) => c.path === "$.qty" && c.before === 2 && c.after === 5));
      assert.ok(diff.bodyChanges.some((c) => c.path === "$.status" && c.before === "queued" && c.after === "expedited"));
      assert.ok(diff.headers.some((h) => h.header === "x-order-mode" && h.after === "expedited"));

      const text = formatDiffText(diff);
      assert.ok(text.includes("$.status"));

      const jDiff = diffJson({ a: [1, 2], x: 1 }, { a: [1, 3, 4], y: 2 });
      assert.ok(jDiff.some((c) => c.path === "$.a[1]" && c.kind === "changed"));
      assert.ok(jDiff.some((c) => c.path === "$.a[2]" && c.kind === "added"));
      assert.ok(jDiff.some((c) => c.path === "$.x" && c.kind === "removed"));
      assert.ok(jDiff.some((c) => c.path === "$.y" && c.kind === "added"));
    });

    await test("11. UI server serves valid inline JS (verified via new Function), REST exports, Replay API, and live SSE", async () => {
      const htmlRes = await httpReq({ port: uiPort, path: "/" });
      assert.equal(htmlRes.status, 200);
      const scriptMatch = htmlRes.body.match(/<script>([\s\S]*?)<\/script>/);
      assert.ok(scriptMatch, "Inline <script> tag must exist");
      // Compile inline script via new Function to guarantee zero syntax errors
      new Function(scriptMatch[1]);

      const openapiYaml = await httpReq({ port: uiPort, path: "/api/export/openapi?format=yaml" });
      assert.equal(openapiYaml.status, 200);
      assert.ok(openapiYaml.body.includes("openapi: 3.1.0"));

      const tsRes = await httpReq({ port: uiPort, path: "/api/export/types" });
      assert.equal(tsRes.status, 200);
      assert.ok(tsRes.body.includes("export interface ApiEndpoints"));

      const harRes = await httpReq({ port: uiPort, path: "/api/export/har?redact=1" });
      assert.equal(harRes.status, 200);
      assert.equal(JSON.parse(harRes.body).log.version, "1.2");

      // Replay via UI API
      const origPost = proxy.exchanges.find((e) => e.method === "POST");
      const replayApiRes = await httpReq({
        port: uiPort,
        method: "POST",
        path: `/api/replay/${origPost.id}`,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ body: JSON.stringify({ item: "gadget", qty: 9, priority: true }) }),
      });
      assert.equal(replayApiRes.status, 200);
      const replayData = JSON.parse(replayApiRes.body);
      assert.equal(replayData.diff.identical, false);
      assert.ok(replayData.diff.bodyChanges.some((c) => c.path === "$.item" && c.after === "gadget"));

      // Live SSE stream test
      const sseEvent = await new Promise((resolve, reject) => {
        const req = http.request({ host: "127.0.0.1", port: uiPort, path: "/api/events" }, (res) => {
          let buf = "";
          res.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            if (buf.includes("event: exchange")) {
              req.destroy();
              resolve(buf);
            }
          });
        });
        req.on("error", (err) => {
          if (err.code !== "ECONNRESET") reject(err);
        });
        req.end();
        setTimeout(() => {
          httpReq({ port: proxyPort, path: "/api/users/777" }).catch(reject);
        }, 40);
      });
      assert.ok(sseEvent.includes("event: exchange"));
      assert.ok(sseEvent.includes("/api/users/777"));
    });

    await test("12. CLI commands (openapi, types, har --redact, diff) work end-to-end on recorded trace.jsonl", async () => {
      const cliPath = path.resolve("bin/wirepeek.mjs");
      const loaded = loadTrace(traceFile);
      assert.ok(loaded.length >= 6);

      const outOpenApi = path.join(tmpDir, "openapi.json");
      execFileSync(process.execPath, [cliPath, "openapi", traceFile, "--out", outOpenApi]);
      const parsedSpec = JSON.parse(fs.readFileSync(outOpenApi, "utf8"));
      assert.equal(parsedSpec.openapi, "3.1.0");

      const outTypes = path.join(tmpDir, "api.d.ts");
      execFileSync(process.execPath, [cliPath, "types", traceFile, "--out", outTypes]);
      assert.ok(fs.readFileSync(outTypes, "utf8").includes("export interface ApiEndpoints"));

      const outHar = path.join(tmpDir, "trace.har");
      execFileSync(process.execPath, [cliPath, "har", traceFile, "--redact", "--out", outHar]);
      const harText = fs.readFileSync(outHar, "utf8");
      assert.equal(JSON.parse(harText).log.version, "1.2");
      assert.ok(!harText.includes("my_live_bearer_token_999"));

      // Diff two exchanges via CLI
      const fileA = path.join(tmpDir, "a.json");
      const fileB = path.join(tmpDir, "b.json");
      const posts = loaded.filter((e) => e.method === "POST");
      fs.writeFileSync(fileA, JSON.stringify(posts[0]));
      fs.writeFileSync(fileB, JSON.stringify(posts[1]));
      const diffOut = execFileSync(process.execPath, [cliPath, "diff", fileA, fileB], { encoding: "utf8" });
      assert.ok(diffOut.includes("Differences:"));
      assert.ok(diffOut.includes("$.status"));
    });
  } finally {
    await ui.close();
    await proxy.close();
    await forwardProxy.close();
    await mock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  console.log(`\nResults: ${passed} passed, ${failed} failed (total ${passed + failed})`);
  if (failed > 0) process.exit(1);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
