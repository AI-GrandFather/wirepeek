/**
 * Zero-dependency HTTP/HTTPS reverse & forward proxy with gzip/deflate/brotli
 * decompression, high-resolution timing, JSONL trace recording, live replay,
 * and RFC 6455 WebSocket upgrade forwarding + incremental frame inspection.
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import zlib from "node:zlib";
import fs from "node:fs";
import { EventEmitter } from "node:events";
import { performance } from "node:perf_hooks";
import { normalizePath } from "./schema-infer.mjs";
import { redactExchange } from "./redactor.mjs";

const WS_OPCODES = {
  0x0: "continuation",
  0x1: "text",
  0x2: "binary",
  0x8: "close",
  0x9: "ping",
  0xa: "pong",
};

/**
 * Incremental RFC 6455 WebSocket frame parser.
 * Handles fragmented TCP chunks, multiple frames per chunk, 7/16/64-bit payload lengths,
 * 4-byte XOR unmasking, and Close frame status code + reason decoding.
 */
export class WebSocketFrameParser {
  /**
   * @param {"client->server" | "server->client"} direction
   * @param {(frame: object) => void} onFrame
   */
  constructor(direction, onFrame) {
    this.direction = direction;
    this.onFrame = onFrame;
    this.buffer = Buffer.alloc(0);
    this.seq = 0;
  }

  /**
   * Feed raw TCP bytes from the WebSocket stream.
   * @param {Buffer} chunk
   */
  push(chunk) {
    if (!chunk || chunk.length === 0) return;
    this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);

    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const bigLen = this.buffer.readBigUInt64BE(2);
        payloadLen = Number(bigLen);
        offset = 10;
      }

      const maskLen = masked ? 4 : 0;
      const totalFrameLen = offset + maskLen + payloadLen;
      if (this.buffer.length < totalFrameLen) return;

      let maskKey = null;
      if (masked) {
        maskKey = this.buffer.subarray(offset, offset + 4);
        offset += 4;
      }

      const rawPayload = Buffer.from(this.buffer.subarray(offset, offset + payloadLen));
      this.buffer = this.buffer.subarray(totalFrameLen);

      if (masked && maskKey) {
        for (let i = 0; i < rawPayload.length; i++) {
          rawPayload[i] ^= maskKey[i & 3];
        }
      }

      const opcodeName = WS_OPCODES[opcode] || "unknown";
      this.seq += 1;

      const frame = {
        id: `wsf_${this.seq}_${Date.now()}`,
        timestamp: new Date().toISOString(),
        direction: this.direction,
        opcode,
        opcodeName,
        fin,
        masked,
        length: rawPayload.length,
        payload: "",
      };

      if (opcode === 0x1) {
        frame.payload = rawPayload.toString("utf8");
      } else if (opcode === 0x8) {
        if (rawPayload.length >= 2) {
          frame.closeCode = rawPayload.readUInt16BE(0);
          frame.closeReason = rawPayload.subarray(2).toString("utf8");
          frame.payload = frame.closeReason
            ? `${frame.closeCode} ${frame.closeReason}`
            : String(frame.closeCode);
        } else {
          frame.payload = rawPayload.toString("utf8");
        }
      } else if (opcode === 0x9 || opcode === 0xa) {
        frame.payload = rawPayload.toString("utf8");
      } else {
        frame.payload = rawPayload.toString("base64");
      }

      this.onFrame(frame);
    }
  }
}

function isTextContentType(contentType = "") {
  const ct = String(contentType).toLowerCase();
  if (!ct) return true;
  return (
    ct.includes("json") ||
    ct.includes("text/") ||
    ct.includes("xml") ||
    ct.includes("javascript") ||
    ct.includes("x-www-form-urlencoded") ||
    ct.includes("graphql") ||
    ct.includes("svg")
  );
}

function decompressBuffer(buf, contentEncoding) {
  if (!buf || buf.length === 0) return buf;
  const enc = String(contentEncoding || "").toLowerCase().trim();
  try {
    if (enc === "gzip" || enc === "x-gzip") return zlib.gunzipSync(buf);
    if (enc === "deflate") {
      try {
        return zlib.inflateSync(buf);
      } catch {
        return zlib.inflateRawSync(buf);
      }
    }
    if (enc === "br") return zlib.brotliDecompressSync(buf);
  } catch {
    return buf;
  }
  return buf;
}

function decodeBody(rawBuf, headers = {}) {
  if (!rawBuf || rawBuf.length === 0) {
    return { body: null, bodyEncoding: "utf8", bodySize: 0, compressedSize: 0, json: undefined };
  }
  const contentEncoding = headers["content-encoding"];
  const contentType = headers["content-type"] || "";
  const decompressed = decompressBuffer(rawBuf, contentEncoding);
  const textLike = isTextContentType(contentType);

  if (textLike) {
    const text = decompressed.toString("utf8");
    let json;
    if (
      String(contentType).toLowerCase().includes("json") ||
      ((text.startsWith("{") && text.endsWith("}")) || (text.startsWith("[") && text.endsWith("]")))
    ) {
      try {
        json = JSON.parse(text);
      } catch {
        // not valid JSON
      }
    }
    return {
      body: text,
      bodyEncoding: "utf8",
      bodySize: decompressed.length,
      compressedSize: rawBuf.length,
      json,
    };
  }

  return {
    body: decompressed.toString("base64"),
    bodyEncoding: "base64",
    bodySize: decompressed.length,
    compressedSize: rawBuf.length,
    json: undefined,
  };
}

function parseQueryObject(urlObj) {
  const query = {};
  for (const [k, v] of urlObj.searchParams.entries()) {
    if (k in query) {
      query[k] = Array.isArray(query[k]) ? [...query[k], v] : [query[k], v];
    } else {
      query[k] = v;
    }
  }
  return query;
}

function parseHttpResponseHeaderBlock(headerStr) {
  const lines = headerStr.split("\r\n");
  const statusLine = lines[0] || "HTTP/1.1 101 Switching Protocols";
  const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})\s*(.*)$/i);
  const status = match ? Number(match[1]) : 101;
  const statusText = match ? match[2] : "Switching Protocols";
  const headers = {};
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(":");
    if (idx <= 0) continue;
    const k = lines[i].slice(0, idx).trim().toLowerCase();
    const v = lines[i].slice(idx + 1).trim();
    headers[k] = k in headers ? (Array.isArray(headers[k]) ? [...headers[k], v] : [headers[k], v]) : v;
  }
  return { status, statusText, headers };
}

/**
 * Load exchanges from a .jsonl or .json trace file.
 * @param {string} filePath
 * @returns {Array<object>}
 */
export function loadTrace(filePath) {
  const raw = fs.readFileSync(filePath, "utf8").trim();
  if (!raw) return [];
  if (raw.startsWith("[")) {
    return JSON.parse(raw);
  }
  if (raw.startsWith("{") && !raw.includes("\n")) {
    return [JSON.parse(raw)];
  }
  // Try full JSON object first (pretty-printed single exchange)
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    // JSONL
  }
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

export class WirepeekProxy extends EventEmitter {
  /**
   * @param {{
   *   target?: string | null,
   *   port?: number,
   *   host?: string,
   *   recordPath?: string | null,
   *   recordSecrets?: boolean, // keep credentials in the recorded trace (default: false)
   *   maxExchanges?: number,
   * }} [opts]
   */
  constructor(opts = {}) {
    super();
    this.target = opts.target ? new URL(opts.target) : null;
    this.port = opts.port ?? 8080;
    this.host = opts.host ?? "127.0.0.1";
    this.recordPath = opts.recordPath || null;
    this.recordSecrets = opts.recordSecrets === true;
    this.maxExchanges = opts.maxExchanges ?? 2000;
    this.exchanges = [];
    this.seq = 0;
    this.sockets = new Set();
    this.server = http.createServer((req, res) => this._handleHttp(req, res));
    this.server.on("connection", (socket) => {
      this.sockets.add(socket);
      socket.on("close", () => this.sockets.delete(socket));
    });
    this.server.on("upgrade", (req, clientSocket, head) => this._handleUpgrade(req, clientSocket, head));
  }

  _nextId() {
    this.seq += 1;
    return `ex_${this.seq}_${Date.now().toString(36)}`;
  }

  _recordExchange(exchange) {
    this.exchanges.push(exchange);
    if (this.exchanges.length > this.maxExchanges) {
      this.exchanges.shift();
    }
    if (this.recordPath) {
      const saved = this.recordSecrets ? exchange : redactExchange(exchange);
      // Owner-only: traces can still hold private payloads after redaction.
      fs.appendFileSync(this.recordPath, JSON.stringify(saved) + "\n", { encoding: "utf8", mode: 0o600 });
    }
    this.emit("exchange", exchange);
  }

  _resolveTargetUrl(req) {
    const rawUrl = req.url || "/";
    // Explicit HTTP proxy mode: absolute URL in request-target
    if (/^https?:\/\//i.test(rawUrl)) {
      return new URL(rawUrl);
    }
    if (this.target) {
      return new URL(rawUrl, this.target);
    }
    if (req.headers.host) {
      return new URL(rawUrl, `http://${req.headers.host}`);
    }
    throw new Error("No target configured and request URL is not absolute.");
  }

  _handleHttp(req, res) {
    let targetUrl;
    try {
      targetUrl = this._resolveTargetUrl(req);
    } catch (err) {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: err.message }));
      return;
    }

    const startEpoch = Date.now();
    const startPerf = performance.now();
    const reqChunks = [];

    req.on("data", (chunk) => reqChunks.push(chunk));
    req.on("end", () => {
      const reqBuf = Buffer.concat(reqChunks);
      const isHttps = targetUrl.protocol === "https:";
      const transport = isHttps ? https : http;

      const outHeaders = { ...req.headers };
      delete outHeaders["proxy-connection"];
      delete outHeaders["transfer-encoding"];
      outHeaders.host = targetUrl.host;
      if (reqBuf.length > 0) {
        outHeaders["content-length"] = String(reqBuf.length);
      }

      const upstreamReq = transport.request(
        {
          protocol: targetUrl.protocol,
          hostname: targetUrl.hostname,
          port: targetUrl.port || (isHttps ? 443 : 80),
          method: req.method,
          path: targetUrl.pathname + targetUrl.search,
          headers: outHeaders,
        },
        (upstreamRes) => {
          const ttfbMs = Number((performance.now() - startPerf).toFixed(2));
          const resChunks = [];

          // Stream status & headers directly to client
          res.writeHead(upstreamRes.statusCode || 502, upstreamRes.statusMessage, upstreamRes.headers);

          upstreamRes.on("data", (chunk) => {
            resChunks.push(chunk);
            res.write(chunk);
          });

          upstreamRes.on("end", () => {
            res.end();
            const totalMs = Number((performance.now() - startPerf).toFixed(2));
            const rawResBuf = Buffer.concat(resChunks);

            const reqDecoded = decodeBody(reqBuf, req.headers);
            const resDecoded = decodeBody(rawResBuf, upstreamRes.headers);
            const { template } = normalizePath(targetUrl.pathname);

            const exchange = {
              id: this._nextId(),
              timestamp: new Date(startEpoch).toISOString(),
              kind: "http",
              method: (req.method || "GET").toUpperCase(),
              url: targetUrl.toString(),
              pathname: targetUrl.pathname,
              normalizedPath: template,
              query: parseQueryObject(targetUrl),
              request: {
                headers: { ...req.headers },
                body: reqDecoded.body,
                bodyEncoding: reqDecoded.bodyEncoding,
                bodySize: reqDecoded.bodySize,
                ...(reqDecoded.json !== undefined ? { json: reqDecoded.json } : {}),
              },
              response: {
                status: upstreamRes.statusCode || 0,
                statusText: upstreamRes.statusMessage || "",
                headers: { ...upstreamRes.headers },
                body: resDecoded.body,
                bodyEncoding: resDecoded.bodyEncoding,
                bodySize: resDecoded.bodySize,
                compressedSize: resDecoded.compressedSize,
                ...(resDecoded.json !== undefined ? { json: resDecoded.json } : {}),
              },
              timing: {
                startMs: startEpoch,
                ttfbMs,
                totalMs,
              },
            };

            this._recordExchange(exchange);
          });
        }
      );

      upstreamReq.on("error", (err) => {
        if (!res.headersSent) {
          res.writeHead(502, { "content-type": "application/json" });
        }
        res.end(JSON.stringify({ error: "Upstream proxy error", detail: err.message }));
      });

      if (reqBuf.length > 0) {
        upstreamReq.write(reqBuf);
      }
      upstreamReq.end();
    });
  }

  _handleUpgrade(req, clientSocket, head) {
    let targetUrl;
    try {
      targetUrl = this._resolveTargetUrl(req);
    } catch {
      clientSocket.destroy();
      return;
    }

    this.sockets.add(clientSocket);
    clientSocket.on("close", () => this.sockets.delete(clientSocket));

    const startEpoch = Date.now();
    const startPerf = performance.now();
    const isSecure = targetUrl.protocol === "https:" || targetUrl.protocol === "wss:";
    const port = Number(targetUrl.port || (isSecure ? 443 : 80));

    const upstreamSocket = isSecure
      ? tls.connect({ host: targetUrl.hostname, port, servername: targetUrl.hostname })
      : net.connect({ host: targetUrl.hostname, port });

    this.sockets.add(upstreamSocket);
    upstreamSocket.on("close", () => this.sockets.delete(upstreamSocket));

    const { template } = normalizePath(targetUrl.pathname);
    const exchange = {
      id: this._nextId(),
      timestamp: new Date(startEpoch).toISOString(),
      kind: "websocket",
      method: "GET",
      url: targetUrl.toString().replace(/^http/, "ws"),
      pathname: targetUrl.pathname,
      normalizedPath: template,
      query: parseQueryObject(targetUrl),
      request: {
        headers: { ...req.headers },
        body: null,
        bodyEncoding: "utf8",
        bodySize: 0,
      },
      response: {
        status: 101,
        statusText: "Switching Protocols",
        headers: {},
        body: null,
        bodyEncoding: "utf8",
        bodySize: 0,
      },
      timing: {
        startMs: startEpoch,
        ttfbMs: 0,
        totalMs: 0,
      },
      wsFrames: [],
    };

    const onFrame = (frame) => {
      exchange.wsFrames.push(frame);
      this.emit("ws-frame", { exchangeId: exchange.id, frame });
    };

    const clientParser = new WebSocketFrameParser("client->server", onFrame);
    const serverParser = new WebSocketFrameParser("server->client", onFrame);

    upstreamSocket.on("connect", () => {
      const headerLines = [`GET ${targetUrl.pathname}${targetUrl.search} HTTP/1.1`];
      for (const [k, v] of Object.entries(req.headers)) {
        if (k.toLowerCase() === "host") {
          headerLines.push(`Host: ${targetUrl.host}`);
        } else if (Array.isArray(v)) {
          for (const item of v) headerLines.push(`${k}: ${item}`);
        } else if (v !== undefined) {
          headerLines.push(`${k}: ${v}`);
        }
      }
      headerLines.push("", "");
      upstreamSocket.write(headerLines.join("\r\n"));
      if (head && head.length > 0) {
        upstreamSocket.write(head);
        clientParser.push(head);
      }
    });

    let handshakeDone = false;
    let handshakeBuf = Buffer.alloc(0);

    upstreamSocket.on("data", (chunk) => {
      clientSocket.write(chunk);
      if (!handshakeDone) {
        handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
        const sepIdx = handshakeBuf.indexOf("\r\n\r\n");
        if (sepIdx !== -1) {
          handshakeDone = true;
          const headerText = handshakeBuf.subarray(0, sepIdx).toString("latin1");
          const parsed = parseHttpResponseHeaderBlock(headerText);
          exchange.response.status = parsed.status;
          exchange.response.statusText = parsed.statusText;
          exchange.response.headers = parsed.headers;
          exchange.timing.ttfbMs = Number((performance.now() - startPerf).toFixed(2));
          exchange.timing.totalMs = exchange.timing.ttfbMs;
          this._recordExchange(exchange);

          const remainder = handshakeBuf.subarray(sepIdx + 4);
          if (remainder.length > 0) {
            serverParser.push(remainder);
          }
          handshakeBuf = Buffer.alloc(0);
        }
      } else {
        serverParser.push(chunk);
      }
    });

    clientSocket.on("data", (chunk) => {
      upstreamSocket.write(chunk);
      clientParser.push(chunk);
    });

    const cleanup = () => {
      exchange.timing.totalMs = Number((performance.now() - startPerf).toFixed(2));
      if (!clientSocket.destroyed) clientSocket.destroy();
      if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    };

    clientSocket.on("error", cleanup);
    upstreamSocket.on("error", cleanup);
    clientSocket.on("close", cleanup);
    upstreamSocket.on("close", cleanup);
  }

  /**
   * Replay a captured exchange with optional mutations (method, url, headers, body, query).
   * @param {object} original
   * @param {{ method?: string, url?: string, headers?: Record<string, string>, body?: string | null, query?: Record<string, string> }} [overrides]
   * @returns {Promise<object>}
   */
  async replayExchange(original, overrides = {}) {
    const method = (overrides.method || original.method || "GET").toUpperCase();
    const targetUrl = new URL(overrides.url || original.url);

    if (overrides.query && typeof overrides.query === "object") {
      targetUrl.search = "";
      for (const [k, v] of Object.entries(overrides.query)) {
        if (v !== undefined && v !== null) targetUrl.searchParams.set(k, String(v));
      }
    }

    const mergedHeaders = { ...(original.request?.headers || {}), ...(overrides.headers || {}) };
    delete mergedHeaders["content-length"];
    delete mergedHeaders["Content-Length"];
    delete mergedHeaders["transfer-encoding"];
    mergedHeaders.host = targetUrl.host;

    const bodyText = overrides.body !== undefined ? overrides.body : original.request?.body;
    const reqBuf = bodyText ? Buffer.from(bodyText, "utf8") : Buffer.alloc(0);
    if (reqBuf.length > 0) {
      mergedHeaders["content-length"] = String(reqBuf.length);
    }

    const isHttps = targetUrl.protocol === "https:";
    const transport = isHttps ? https : http;
    const startEpoch = Date.now();
    const startPerf = performance.now();

    return new Promise((resolve, reject) => {
      const req = transport.request(
        {
          protocol: targetUrl.protocol,
          hostname: targetUrl.hostname,
          port: targetUrl.port || (isHttps ? 443 : 80),
          method,
          path: targetUrl.pathname + targetUrl.search,
          headers: mergedHeaders,
        },
        (res) => {
          const ttfbMs = Number((performance.now() - startPerf).toFixed(2));
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            const totalMs = Number((performance.now() - startPerf).toFixed(2));
            const rawResBuf = Buffer.concat(chunks);
            const reqDecoded = decodeBody(reqBuf, mergedHeaders);
            const resDecoded = decodeBody(rawResBuf, res.headers);
            const { template } = normalizePath(targetUrl.pathname);

            const exchange = {
              id: this._nextId(),
              timestamp: new Date(startEpoch).toISOString(),
              kind: "http",
              method,
              url: targetUrl.toString(),
              pathname: targetUrl.pathname,
              normalizedPath: template,
              query: parseQueryObject(targetUrl),
              replayedFrom: original.id,
              request: {
                headers: mergedHeaders,
                body: reqDecoded.body,
                bodyEncoding: reqDecoded.bodyEncoding,
                bodySize: reqDecoded.bodySize,
                ...(reqDecoded.json !== undefined ? { json: reqDecoded.json } : {}),
              },
              response: {
                status: res.statusCode || 0,
                statusText: res.statusMessage || "",
                headers: { ...res.headers },
                body: resDecoded.body,
                bodyEncoding: resDecoded.bodyEncoding,
                bodySize: resDecoded.bodySize,
                compressedSize: resDecoded.compressedSize,
                ...(resDecoded.json !== undefined ? { json: resDecoded.json } : {}),
              },
              timing: {
                startMs: startEpoch,
                ttfbMs,
                totalMs,
              },
            };

            this._recordExchange(exchange);
            resolve(exchange);
          });
        }
      );

      req.on("error", reject);
      if (reqBuf.length > 0) req.write(reqBuf);
      req.end();
    });
  }

  getExchangeById(id) {
    return this.exchanges.find((e) => e.id === id) || null;
  }

  clear() {
    this.exchanges = [];
  }

  /**
   * Start listening on host:port.
   * @returns {Promise<{ host: string, port: number }>}
   */
  listen() {
    return new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.port, this.host, () => {
        const addr = this.server.address();
        this.port = typeof addr === "object" && addr ? addr.port : this.port;
        resolve({ host: this.host, port: this.port });
      });
    });
  }

  /**
   * Close proxy server and destroy all active keep-alive / WebSocket sockets immediately.
   * @returns {Promise<void>}
   */
  close() {
    for (const sock of this.sockets) {
      sock.destroy();
    }
    this.sockets.clear();
    return new Promise((resolve) => {
      if (!this.server.listening) return resolve();
      this.server.close(() => resolve());
    });
  }
}
