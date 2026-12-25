/**
 * Export captured HTTP exchanges to curl, JS fetch(), Python requests, and HAR 1.2.
 * Supports optional secret/PII redaction before exporting.
 */

import { redactExchange } from "./redactor.mjs";

const SKIP_REQUEST_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "transfer-encoding",
  "accept-encoding",
  "proxy-connection",
]);

function shellQuote(str) {
  return "'" + String(str).replace(/'/g, "'\\''") + "'";
}

function getFilteredHeaders(headers = {}, includeAll = false) {
  const out = [];
  for (const [k, v] of Object.entries(headers || {})) {
    if (!includeAll && SKIP_REQUEST_HEADERS.has(k.toLowerCase())) continue;
    if (Array.isArray(v)) {
      for (const item of v) out.push([k, String(item)]);
    } else if (v !== undefined && v !== null) {
      out.push([k, String(v)]);
    }
  }
  return out;
}

/**
 * Export an exchange as a properly shell-escaped curl command.
 * @param {object} exchange
 * @param {{ redact?: boolean, redactOptions?: object }} [opts]
 * @returns {string}
 */
export function toCurl(exchange, opts = {}) {
  const ex = opts.redact ? redactExchange(exchange, opts.redactOptions) : exchange;
  const parts = ["curl"];
  const method = (ex.method || "GET").toUpperCase();
  if (method !== "GET") {
    parts.push(`-X ${method}`);
  }
  parts.push(shellQuote(ex.url));

  for (const [k, v] of getFilteredHeaders(ex.request?.headers)) {
    parts.push(`-H ${shellQuote(`${k}: ${v}`)}`);
  }

  if (ex.request?.body && ex.request.body.length > 0) {
    parts.push(`--data-raw ${shellQuote(ex.request.body)}`);
  }

  return parts.join(" \\\n  ");
}

/**
 * Export an exchange as a modern JavaScript fetch() snippet.
 * @param {object} exchange
 * @param {{ redact?: boolean, redactOptions?: object }} [opts]
 * @returns {string}
 */
export function toFetch(exchange, opts = {}) {
  const ex = opts.redact ? redactExchange(exchange, opts.redactOptions) : exchange;
  const method = (ex.method || "GET").toUpperCase();
  const headers = Object.fromEntries(getFilteredHeaders(ex.request?.headers));

  const initLines = [`  method: ${JSON.stringify(method)},`];
  if (Object.keys(headers).length > 0) {
    initLines.push(`  headers: ${JSON.stringify(headers, null, 2).replace(/\n/g, "\n  ")},`);
  }
  if (ex.request?.body && ex.request.body.length > 0) {
    if (ex.request.json !== undefined) {
      initLines.push(`  body: JSON.stringify(${JSON.stringify(ex.request.json, null, 2).replace(/\n/g, "\n  ")}),`);
    } else {
      initLines.push(`  body: ${JSON.stringify(ex.request.body)},`);
    }
  }

  return [
    `const response = await fetch(${JSON.stringify(ex.url)}, {`,
    ...initLines,
    "});",
    "const data = await response.text();",
    "console.log(response.status, data);",
  ].join("\n");
}

/**
 * Export an exchange as a Python requests snippet.
 * @param {object} exchange
 * @param {{ redact?: boolean, redactOptions?: object }} [opts]
 * @returns {string}
 */
export function toPythonRequests(exchange, opts = {}) {
  const ex = opts.redact ? redactExchange(exchange, opts.redactOptions) : exchange;
  const method = (ex.method || "GET").toLowerCase();
  const headers = Object.fromEntries(getFilteredHeaders(ex.request?.headers));

  let baseUrl = ex.url;
  let params = {};
  try {
    const u = new URL(ex.url);
    for (const [k, v] of u.searchParams.entries()) {
      params[k] = v;
    }
    u.search = "";
    baseUrl = u.toString();
  } catch {
    // keep raw url
  }

  const lines = ["import requests", ""];
  const args = [JSON.stringify(baseUrl)];

  if (Object.keys(params).length > 0) {
    lines.push(`params = ${JSON.stringify(params, null, 2)}`);
    args.push("params=params");
  }
  if (Object.keys(headers).length > 0) {
    lines.push(`headers = ${JSON.stringify(headers, null, 2)}`);
    args.push("headers=headers");
  }
  if (ex.request?.body && ex.request.body.length > 0) {
    if (ex.request.json !== undefined) {
      lines.push(`payload = ${toPythonLiteral(ex.request.json)}`);
      args.push("json=payload");
    } else {
      lines.push(`data = ${JSON.stringify(ex.request.body)}`);
      args.push("data=data");
    }
  }

  lines.push(`response = requests.${method}(${args.join(", ")})`);
  lines.push("print(response.status_code, response.text)");
  return lines.join("\n");
}

function toPythonLiteral(val, indent = 0) {
  const pad = "    ".repeat(indent);
  const nextPad = "    ".repeat(indent + 1);
  if (val === null) return "None";
  if (val === true) return "True";
  if (val === false) return "False";
  if (typeof val === "number") return String(val);
  if (typeof val === "string") return JSON.stringify(val);
  if (Array.isArray(val)) {
    if (val.length === 0) return "[]";
    const items = val.map((v) => `${nextPad}${toPythonLiteral(v, indent + 1)}`).join(",\n");
    return `[\n${items}\n${pad}]`;
  }
  if (typeof val === "object") {
    const entries = Object.entries(val);
    if (entries.length === 0) return "{}";
    const items = entries
      .map(([k, v]) => `${nextPad}${JSON.stringify(k)}: ${toPythonLiteral(v, indent + 1)}`)
      .join(",\n");
    return `{\n${items}\n${pad}}`;
  }
  return JSON.stringify(val);
}

function headersToHarList(headers = {}) {
  const list = [];
  for (const [name, val] of Object.entries(headers || {})) {
    if (Array.isArray(val)) {
      for (const item of val) list.push({ name, value: String(item) });
    } else if (val !== undefined && val !== null) {
      list.push({ name, value: String(val) });
    }
  }
  return list;
}

function parseMimeType(headers = {}) {
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === "content-type") {
      return (Array.isArray(v) ? v[0] : String(v)).split(";")[0].trim();
    }
  }
  return "application/octet-stream";
}

/**
 * Export an array of captured exchanges as a standard HAR 1.2 archive object.
 * @param {Array<object>} exchanges
 * @param {{ redact?: boolean, redactOptions?: object }} [opts]
 * @returns {object}
 */
export function toHar(exchanges, opts = {}) {
  const entries = exchanges
    .filter((ex) => ex.kind !== "websocket")
    .map((rawEx) => {
      const ex = opts.redact ? redactExchange(rawEx, opts.redactOptions) : rawEx;
      const queryString = [];
      try {
        const u = new URL(ex.url);
        for (const [name, value] of u.searchParams.entries()) {
          queryString.push({ name, value });
        }
      } catch {
        // ignore invalid url
      }

      const reqHeaders = headersToHarList(ex.request?.headers);
      const resHeaders = headersToHarList(ex.response?.headers);
      const reqBody = ex.request?.body || "";
      const resBody = ex.response?.body || "";
      const ttfb = ex.timing?.ttfbMs ?? 0;
      const total = ex.timing?.totalMs ?? 0;
      const receive = Math.max(0, Number((total - ttfb).toFixed(2)));

      const harRequest = {
        method: (ex.method || "GET").toUpperCase(),
        url: ex.url,
        httpVersion: "HTTP/1.1",
        cookies: [],
        headers: reqHeaders,
        queryString,
        headersSize: -1,
        bodySize: ex.request?.bodySize ?? Buffer.byteLength(reqBody),
      };

      if (reqBody.length > 0) {
        harRequest.postData = {
          mimeType: parseMimeType(ex.request?.headers),
          text: reqBody,
        };
      }

      const harResponse = {
        status: ex.response?.status ?? 0,
        statusText: ex.response?.statusText ?? "",
        httpVersion: "HTTP/1.1",
        cookies: [],
        headers: resHeaders,
        content: {
          size: ex.response?.bodySize ?? Buffer.byteLength(resBody),
          mimeType: parseMimeType(ex.response?.headers),
          text: resBody,
          ...(ex.response?.bodyEncoding === "base64" ? { encoding: "base64" } : {}),
        },
        redirectURL: "",
        headersSize: -1,
        bodySize: ex.response?.compressedSize ?? ex.response?.bodySize ?? Buffer.byteLength(resBody),
      };

      return {
        startedDateTime: ex.timestamp || new Date().toISOString(),
        time: total,
        request: harRequest,
        response: harResponse,
        cache: {},
        timings: {
          send: 0,
          wait: ttfb,
          receive,
        },
      };
    });

  return {
    log: {
      version: "1.2",
      creator: {
        name: "wirepeek",
        version: "1.0.0",
      },
      entries,
    },
  };
}
