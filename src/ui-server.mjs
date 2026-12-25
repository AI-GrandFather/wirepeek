/**
 * Zero-CDN local browser inspector UI for wirepeek (default http://localhost:3870).
 * Streams live exchanges and WebSocket frames via Server-Sent Events (SSE),
 * provides filtering, pretty JSON inspection, live Replay & Diff, and one-click exports.
 */

import http from "node:http";
import { generateOpenApi, generateTypeScriptTypes, toYaml } from "./schema-infer.mjs";
import { toCurl, toFetch, toPythonRequests, toHar } from "./exporters.mjs";
import { diffExchanges } from "./diff.mjs";

function clientBootstrap() {
  const state = {
    exchanges: [],
    selectedId: null,
    activeTab: "headers",
    exportFmt: "curl",
    redact: true,
    lastDiff: null,
    filterMethod: "ALL",
    filterStatus: "ALL",
    search: "",
  };

  const el = (id) => document.getElementById(id);
  const escMap = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => escMap[c]);

  function statusClass(code, kind) {
    if (kind === "websocket") return "st-ws";
    if (code >= 500) return "st-5xx";
    if (code >= 400) return "st-4xx";
    if (code >= 300) return "st-3xx";
    if (code >= 200) return "st-2xx";
    return "st-other";
  }

  function matchesFilter(ex) {
    if (state.filterMethod !== "ALL") {
      if (state.filterMethod === "WS") {
        if (ex.kind !== "websocket") return false;
      } else if (ex.method !== state.filterMethod) {
        return false;
      }
    }
    if (state.filterStatus !== "ALL") {
      const s = ex.response ? ex.response.status : 0;
      if (state.filterStatus === "2xx" && (s < 200 || s >= 300)) return false;
      if (state.filterStatus === "3xx" && (s < 300 || s >= 400)) return false;
      if (state.filterStatus === "4xx" && (s < 400 || s >= 500)) return false;
      if (state.filterStatus === "5xx" && s < 500) return false;
    }
    if (state.search.trim()) {
      const q = state.search.toLowerCase();
      const hay = [
        ex.method,
        ex.url,
        ex.normalizedPath,
        ex.request && ex.request.body,
        ex.response && ex.response.body,
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }

  function renderStats() {
    const wsFrames = state.exchanges.reduce((acc, ex) => acc + (ex.wsFrames ? ex.wsFrames.length : 0), 0);
    el("stats").textContent = state.exchanges.length + " exchanges | " + wsFrames + " WS frames";
  }

  function renderList() {
    renderStats();
    const filtered = state.exchanges.filter(matchesFilter);
    const maxMs = Math.max(10, ...filtered.map((x) => (x.timing && x.timing.totalMs) || 1));
    const tbody = el("traffic-body");
    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty">Waiting for traffic...</td></tr>';
      return;
    }
    tbody.innerHTML = filtered
      .map((ex) => {
        const active = ex.id === state.selectedId ? " selected" : "";
        const methodLabel = ex.kind === "websocket" ? "WS" : ex.method;
        const status = ex.response ? ex.response.status : "-";
        const total = ex.timing ? ex.timing.totalMs : 0;
        const pct = Math.min(100, Math.round((total / maxMs) * 100));
        const badge = ex.replayedFrom ? '<span class="tag">replay</span>' : "";
        const wsCount =
          ex.kind === "websocket"
            ? '<span class="tag">' + (ex.wsFrames ? ex.wsFrames.length : 0) + "f</span>"
            : "";
        return (
          '<tr class="row' +
          active +
          '" data-id="' +
          esc(ex.id) +
          '">' +
          '<td><span class="m m-' +
          esc(methodLabel.toLowerCase()) +
          '">' +
          esc(methodLabel) +
          "</span></td>" +
          '<td><span class="st ' +
          statusClass(status, ex.kind) +
          '">' +
          esc(status) +
          "</span></td>" +
          '<td class="path" title="' +
          esc(ex.url) +
          '">' +
          esc(ex.pathname || ex.url) +
          badge +
          wsCount +
          "</td>" +
          '<td class="num">' +
          esc(total) +
          "ms</td>" +
          '<td><div class="bar"><div class="bar-fill" style="width:' +
          pct +
          '%"></div></div></td>' +
          "</tr>"
        );
      })
      .join("");
  }

  function prettyBody(side) {
    if (!side || !side.body) return "(empty)";
    if (side.json !== undefined) return JSON.stringify(side.json, null, 2);
    try {
      return JSON.stringify(JSON.parse(side.body), null, 2);
    } catch {
      return side.body;
    }
  }

  function renderHeadersTable(headers) {
    const entries = Object.entries(headers || {});
    if (entries.length === 0) return '<div class="muted">None</div>';
    return (
      '<table class="kv">' +
      entries
        .map(
          ([k, v]) =>
            '<tr><td class="k">' +
            esc(k) +
            '</td><td class="v">' +
            esc(Array.isArray(v) ? v.join(", ") : v) +
            "</td></tr>"
        )
        .join("") +
      "</table>"
    );
  }

  function renderDiffBlock(diff) {
    if (!diff) return "";
    if (diff.identical) {
      return '<div class="diff-ok">Identical response (status, headers, and body match).</div>';
    }
    let html =
      '<div class="diff-box"><strong>Diff Summary:</strong> status ' +
      esc(diff.status.before) +
      " -&gt; " +
      esc(diff.status.after) +
      " | header changes: " +
      diff.headers.length +
      " | body changes: " +
      diff.bodyChanges.length +
      "</div>";
    if (diff.bodyChanges.length > 0) {
      const lines = diff.bodyChanges
        .map((c) =>
          esc(c.kind.toUpperCase() + " " + c.path + ": " + JSON.stringify(c.before) + " -> " + JSON.stringify(c.after))
        )
        .join("\n");
      html += '<pre class="code">' + lines + "</pre>";
    }
    return html;
  }

  function renderDetail() {
    const pane = el("detail-content");
    const ex = state.exchanges.find((x) => x.id === state.selectedId);
    if (!ex) {
      pane.innerHTML =
        '<div class="empty">Select a captured request to inspect headers, body, WebSocket frames, replay, or export.</div>';
      return;
    }
    if (state.activeTab === "headers") {
      pane.innerHTML =
        '<div class="meta"><strong>' +
        esc(ex.method) +
        "</strong> " +
        esc(ex.url) +
        '<div class="sub">Normalized: <code>' +
        esc(ex.normalizedPath) +
        "</code> | TTFB: " +
        esc(ex.timing ? ex.timing.ttfbMs : 0) +
        "ms | Total: " +
        esc(ex.timing ? ex.timing.totalMs : 0) +
        "ms</div></div>" +
        "<h4>Request Headers</h4>" +
        renderHeadersTable(ex.request && ex.request.headers) +
        "<h4>Response Headers (" +
        esc(ex.response ? ex.response.status : "-") +
        ")</h4>" +
        renderHeadersTable(ex.response && ex.response.headers);
    } else if (state.activeTab === "body") {
      if (ex.kind === "websocket") {
        const frames = ex.wsFrames || [];
        pane.innerHTML =
          "<h4>WebSocket Frames (" +
          frames.length +
          ")</h4>" +
          (frames.length === 0
            ? '<div class="muted">No frames captured yet.</div>'
            : '<table class="kv"><tr><th>Dir</th><th>Opcode</th><th>Len</th><th>Payload</th></tr>' +
              frames
                .map(
                  (f) =>
                    "<tr><td>" +
                    esc(f.direction) +
                    "</td><td>" +
                    esc(f.opcodeName) +
                    "</td><td>" +
                    esc(f.length) +
                    "</td><td><code>" +
                    esc(f.payload) +
                    "</code></td></tr>"
                )
                .join("") +
              "</table>");
      } else {
        pane.innerHTML =
          '<h4>Request Body</h4><pre class="code">' +
          esc(prettyBody(ex.request)) +
          '</pre><h4>Response Body</h4><pre class="code">' +
          esc(prettyBody(ex.response)) +
          "</pre>";
      }
    } else if (state.activeTab === "replay") {
      const reqHeadersJson = JSON.stringify((ex.request && ex.request.headers) || {}, null, 2);
      const reqBody = (ex.request && ex.request.body) || "";
      pane.innerHTML =
        '<div class="replay-form">' +
        '<div class="row-inline"><input id="rp-method" value="' +
        esc(ex.method) +
        '" style="width:90px" />' +
        '<input id="rp-url" value="' +
        esc(ex.url) +
        '" style="flex:1" />' +
        '<button id="rp-send" class="btn primary">Send Replay &amp; Diff</button></div>' +
        '<label>Headers (JSON)</label><textarea id="rp-headers" rows="5">' +
        esc(reqHeadersJson) +
        "</textarea>" +
        '<label>Body</label><textarea id="rp-body" rows="6">' +
        esc(reqBody) +
        "</textarea>" +
        '<div id="rp-diff">' +
        (state.lastDiff ? renderDiffBlock(state.lastDiff) : "") +
        "</div></div>";
      el("rp-send").onclick = async () => {
        let parsedHeaders = {};
        try {
          parsedHeaders = JSON.parse(el("rp-headers").value || "{}");
        } catch {
          alert("Invalid headers JSON");
          return;
        }
        const resp = await fetch("/api/replay/" + encodeURIComponent(ex.id), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            method: el("rp-method").value,
            url: el("rp-url").value,
            headers: parsedHeaders,
            body: el("rp-body").value,
          }),
        });
        const data = await resp.json();
        state.lastDiff = data.diff;
        el("rp-diff").innerHTML = renderDiffBlock(data.diff);
      };
    } else if (state.activeTab === "export") {
      pane.innerHTML =
        '<div class="row-inline">' +
        '<select id="exp-fmt">' +
        '<option value="curl"' +
        (state.exportFmt === "curl" ? " selected" : "") +
        ">curl</option>" +
        '<option value="fetch"' +
        (state.exportFmt === "fetch" ? " selected" : "") +
        ">JS fetch()</option>" +
        '<option value="python"' +
        (state.exportFmt === "python" ? " selected" : "") +
        ">Python requests</option>" +
        "</select>" +
        '<label class="chk"><input type="checkbox" id="exp-redact"' +
        (state.redact ? " checked" : "") +
        " /> Redact secrets</label>" +
        '<button id="exp-copy" class="btn">Copy</button></div>' +
        '<pre id="exp-out" class="code">Loading...</pre>';
      const loadSnippet = async () => {
        const r = await fetch(
          "/api/export/snippet/" +
            encodeURIComponent(ex.id) +
            "?format=" +
            encodeURIComponent(state.exportFmt) +
            "&redact=" +
            (state.redact ? "1" : "0")
        );
        el("exp-out").textContent = await r.text();
      };
      el("exp-fmt").onchange = (ev) => {
        state.exportFmt = ev.target.value;
        loadSnippet();
      };
      el("exp-redact").onchange = (ev) => {
        state.redact = ev.target.checked;
        loadSnippet();
      };
      el("exp-copy").onclick = () =>
        navigator.clipboard && navigator.clipboard.writeText(el("exp-out").textContent);
      loadSnippet();
    }
  }

  async function showModalExport(title, url) {
    const res = await fetch(url);
    const text = await res.text();
    el("modal-title").textContent = title;
    el("modal-body").textContent = text;
    el("modal").classList.add("open");
  }

  el("traffic-body").onclick = (ev) => {
    const tr = ev.target.closest("tr[data-id]");
    if (!tr) return;
    state.selectedId = tr.getAttribute("data-id");
    state.lastDiff = null;
    renderList();
    renderDetail();
  };

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.onclick = () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.activeTab = btn.getAttribute("data-tab");
      renderDetail();
    };
  });

  el("f-method").onchange = (ev) => {
    state.filterMethod = ev.target.value;
    renderList();
  };
  el("f-status").onchange = (ev) => {
    state.filterStatus = ev.target.value;
    renderList();
  };
  el("f-search").oninput = (ev) => {
    state.search = ev.target.value;
    renderList();
  };
  el("btn-openapi").onclick = () => showModalExport("OpenAPI 3.1.0 (YAML)", "/api/export/openapi?format=yaml");
  el("btn-types").onclick = () => showModalExport("TypeScript Interfaces", "/api/export/types");
  el("btn-har").onclick = () => showModalExport("HAR 1.2 (Redacted)", "/api/export/har?redact=1");
  el("btn-clear").onclick = async () => {
    await fetch("/api/exchanges", { method: "DELETE" });
    state.exchanges = [];
    state.selectedId = null;
    renderList();
    renderDetail();
  };
  el("modal-close").onclick = () => el("modal").classList.remove("open");
  el("modal-copy").onclick = () =>
    navigator.clipboard && navigator.clipboard.writeText(el("modal-body").textContent);

  fetch("/api/exchanges")
    .then((r) => r.json())
    .then((list) => {
      state.exchanges = list;
      if (list.length > 0 && !state.selectedId) state.selectedId = list[list.length - 1].id;
      renderList();
      renderDetail();
    });

  const sse = new EventSource("/api/events");
  sse.addEventListener("exchange", (ev) => {
    const ex = JSON.parse(ev.data);
    state.exchanges.push(ex);
    renderList();
    if (state.selectedId === ex.id) renderDetail();
  });
  sse.addEventListener("ws-frame", (ev) => {
    const msg = JSON.parse(ev.data);
    const ex = state.exchanges.find((x) => x.id === msg.exchangeId);
    if (ex) {
      ex.wsFrames = ex.wsFrames || [];
      ex.wsFrames.push(msg.frame);
      renderList();
      if (state.selectedId === ex.id) renderDetail();
    }
  });
}

export function renderUiHtml() {
  const inlineScript = `(${clientBootstrap.toString()})();`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>wirepeek — Local HTTP/WebSocket Inspector</title>
<style>
  :root { --bg:#0d1117; --panel:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --green:#3fb950; --yellow:#d29922; --red:#f85149; --purple:#bc8cff; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; background:var(--bg); color:var(--text); font-size:13px; height:100vh; display:flex; flex-direction:column; }
  header { display:flex; align-items:center; justify-content:space-between; padding:10px 16px; background:var(--panel); border-bottom:1px solid var(--border); gap:12px; }
  .brand { font-weight:700; font-size:15px; color:var(--accent); display:flex; align-items:center; gap:8px; }
  .dot { width:8px; height:8px; border-radius:50%; background:var(--green); display:inline-block; }
  .actions { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
  .btn { background:#21262d; color:var(--text); border:1px solid var(--border); padding:5px 10px; border-radius:6px; cursor:pointer; font:inherit; font-size:12px; }
  .btn:hover { border-color:var(--accent); }
  .btn.primary { background:#1f6feb; border-color:#388bfd; color:#fff; }
  .filters { display:flex; gap:8px; padding:8px 16px; border-bottom:1px solid var(--border); background:#0f141b; }
  select, input, textarea { background:var(--panel); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:5px 8px; font:inherit; font-size:12px; }
  #f-search { flex:1; }
  main { flex:1; display:grid; grid-template-columns:1.1fr 1fr; min-height:0; }
  .pane { overflow:auto; border-right:1px solid var(--border); }
  .pane:last-child { border-right:none; display:flex; flex-direction:column; }
  table { width:100%; border-collapse:collapse; }
  th, td { text-align:left; padding:6px 10px; border-bottom:1px solid #21262d; }
  th { position:sticky; top:0; background:var(--panel); color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; }
  tr.row { cursor:pointer; }
  tr.row:hover { background:#161b22; }
  tr.row.selected { background:#1f2937; }
  .m { font-weight:700; font-size:11px; padding:2px 6px; border-radius:4px; }
  .m-get { color:#58a6ff; background:rgba(88,166,255,.15); }
  .m-post { color:#3fb950; background:rgba(63,185,80,.15); }
  .m-put, .m-patch { color:#d29922; background:rgba(210,153,34,.15); }
  .m-delete { color:#f85149; background:rgba(248,81,73,.15); }
  .m-ws { color:#bc8cff; background:rgba(188,140,255,.15); }
  .st { font-weight:700; font-size:11px; }
  .st-2xx { color:var(--green); } .st-3xx { color:var(--accent); } .st-4xx { color:var(--yellow); } .st-5xx { color:var(--red); } .st-ws { color:var(--purple); }
  .path { max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .tag { margin-left:6px; font-size:10px; padding:1px 5px; border-radius:4px; background:#30363d; color:var(--muted); }
  .num { text-align:right; color:var(--muted); white-space:nowrap; }
  .bar { width:70px; height:6px; background:#21262d; border-radius:3px; overflow:hidden; }
  .bar-fill { height:100%; background:var(--accent); }
  .tabs { display:flex; border-bottom:1px solid var(--border); background:var(--panel); }
  .tab { background:none; border:none; border-bottom:2px solid transparent; color:var(--muted); padding:9px 14px; cursor:pointer; font:inherit; font-size:12px; }
  .tab.active { color:var(--text); border-bottom-color:var(--accent); }
  #detail-content { padding:14px; overflow:auto; flex:1; }
  .meta { margin-bottom:12px; word-break:break-all; }
  .sub { color:var(--muted); font-size:11px; margin-top:4px; }
  h4 { margin:14px 0 6px; font-size:12px; color:var(--muted); text-transform:uppercase; }
  .kv td { padding:4px 8px; vertical-align:top; word-break:break-all; }
  .kv .k { color:var(--accent); width:32%; }
  .code { background:#0b0f14; border:1px solid var(--border); border-radius:6px; padding:10px; overflow:auto; white-space:pre-wrap; word-break:break-word; max-height:360px; margin:6px 0; }
  .empty, .muted { color:var(--muted); padding:20px; text-align:center; }
  .replay-form { display:flex; flex-direction:column; gap:8px; }
  .row-inline { display:flex; gap:8px; align-items:center; }
  .chk { display:flex; align-items:center; gap:4px; color:var(--muted); font-size:12px; }
  .diff-ok { padding:10px; border-radius:6px; background:rgba(63,185,80,.15); color:var(--green); }
  .diff-box { padding:10px; border-radius:6px; background:rgba(210,153,34,.15); color:var(--yellow); margin-bottom:6px; }
  .modal { position:fixed; inset:0; background:rgba(0,0,0,.7); display:none; align-items:center; justify-content:center; padding:24px; }
  .modal.open { display:flex; }
  .modal-card { background:var(--panel); border:1px solid var(--border); border-radius:8px; width:min(900px,100%); max-height:85vh; display:flex; flex-direction:column; }
  .modal-head { display:flex; justify-content:space-between; align-items:center; padding:10px 14px; border-bottom:1px solid var(--border); }
  #modal-body { margin:0; padding:14px; overflow:auto; white-space:pre-wrap; font-size:12px; }
</style>
</head>
<body>
  <header>
    <div class="brand"><span class="dot"></span>wirepeek <span id="stats" class="muted" style="padding:0;font-weight:400;font-size:12px">0 exchanges</span></div>
    <div class="actions">
      <button id="btn-openapi" class="btn">OpenAPI 3.1</button>
      <button id="btn-types" class="btn">TypeScript</button>
      <button id="btn-har" class="btn">HAR 1.2</button>
      <button id="btn-clear" class="btn">Clear</button>
    </div>
  </header>
  <div class="filters">
    <select id="f-method"><option value="ALL">All Methods</option><option>GET</option><option>POST</option><option>PUT</option><option>PATCH</option><option>DELETE</option><option value="WS">WS</option></select>
    <select id="f-status"><option value="ALL">All Status</option><option value="2xx">2xx</option><option value="3xx">3xx</option><option value="4xx">4xx</option><option value="5xx">5xx</option></select>
    <input id="f-search" placeholder="Filter by path, URL, or body text..." />
  </div>
  <main>
    <section class="pane">
      <table>
        <thead><tr><th>Method</th><th>Status</th><th>Path</th><th class="num">Time</th><th>Bar</th></tr></thead>
        <tbody id="traffic-body"><tr><td colspan="5" class="empty">Waiting for traffic...</td></tr></tbody>
      </table>
    </section>
    <section class="pane">
      <div class="tabs">
        <button class="tab active" data-tab="headers">Headers</button>
        <button class="tab" data-tab="body">Body / WS</button>
        <button class="tab" data-tab="replay">Replay &amp; Diff</button>
        <button class="tab" data-tab="export">Export</button>
      </div>
      <div id="detail-content"><div class="empty">Select a captured request to inspect.</div></div>
    </section>
  </main>
  <div id="modal" class="modal">
    <div class="modal-card">
      <div class="modal-head"><strong id="modal-title">Export</strong><div class="actions"><button id="modal-copy" class="btn">Copy</button><button id="modal-close" class="btn">Close</button></div></div>
      <pre id="modal-body"></pre>
    </div>
  </div>
  <script>
${inlineScript}
  </script>
</body>
</html>`;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text ? JSON.parse(text) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

export class WirepeekUiServer {
  /**
   * @param {import("./proxy.mjs").WirepeekProxy} proxy
   * @param {{ port?: number, host?: string }} [opts]
   */
  constructor(proxy, opts = {}) {
    this.proxy = proxy;
    this.port = opts.port ?? 3870;
    this.host = opts.host ?? "127.0.0.1";
    this.sseClients = new Set();
    this.sockets = new Set();

    this._onExchange = (exchange) => this._broadcast("exchange", exchange);
    this._onWsFrame = (payload) => this._broadcast("ws-frame", payload);
    this.proxy.on("exchange", this._onExchange);
    this.proxy.on("ws-frame", this._onWsFrame);

    this.server = http.createServer((req, res) => this._handle(req, res));
    this.server.on("connection", (sock) => {
      this.sockets.add(sock);
      sock.on("close", () => this.sockets.delete(sock));
    });
  }

  _broadcast(event, data) {
    const frame = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const res of this.sseClients) {
      res.write(frame);
    }
  }

  async _handle(req, res) {
    const url = new URL(req.url || "/", `http://${this.host}:${this.port}`);
    const p = url.pathname;

    if (req.method === "GET" && p === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(renderUiHtml());
      return;
    }

    if (req.method === "GET" && p === "/api/events") {
      res.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache",
        connection: "keep-alive",
      });
      res.write(": connected\n\n");
      this.sseClients.add(res);
      req.on("close", () => this.sseClients.delete(res));
      return;
    }

    if (req.method === "GET" && p === "/api/exchanges") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(this.proxy.exchanges));
      return;
    }

    if (req.method === "DELETE" && p === "/api/exchanges") {
      this.proxy.clear();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (req.method === "POST" && p.startsWith("/api/replay/")) {
      const id = decodeURIComponent(p.slice("/api/replay/".length));
      const original = this.proxy.getExchangeById(id);
      if (!original) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Exchange not found" }));
        return;
      }
      try {
        const overrides = await readJsonBody(req);
        const replayed = await this.proxy.replayExchange(original, overrides);
        const diff = diffExchanges(original, replayed);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ original, replayed, diff }));
      } catch (err) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: err.message }));
      }
      return;
    }

    if (req.method === "GET" && p === "/api/export/openapi") {
      const format = url.searchParams.get("format") || "json";
      const spec = generateOpenApi(this.proxy.exchanges);
      if (format === "yaml") {
        res.writeHead(200, { "content-type": "application/yaml; charset=utf-8" });
        res.end(toYaml(spec) + "\n");
      } else {
        res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(spec, null, 2));
      }
      return;
    }

    if (req.method === "GET" && p === "/api/export/types") {
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      res.end(generateTypeScriptTypes(this.proxy.exchanges));
      return;
    }

    if (req.method === "GET" && p === "/api/export/har") {
      const redact = url.searchParams.get("redact") !== "0";
      const har = toHar(this.proxy.exchanges, { redact });
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(har, null, 2));
      return;
    }

    if (req.method === "GET" && p.startsWith("/api/export/snippet/")) {
      const id = decodeURIComponent(p.slice("/api/export/snippet/".length));
      const ex = this.proxy.getExchangeById(id);
      if (!ex) {
        res.writeHead(404, { "content-type": "text/plain" });
        res.end("Exchange not found");
        return;
      }
      const format = url.searchParams.get("format") || "curl";
      const redact = url.searchParams.get("redact") !== "0";
      let snippet = "";
      if (format === "fetch") snippet = toFetch(ex, { redact });
      else if (format === "python") snippet = toPythonRequests(ex, { redact });
      else snippet = toCurl(ex, { redact });
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
      res.end(snippet);
      return;
    }

    if (req.method === "GET" && p === "/api/diff") {
      const a = this.proxy.getExchangeById(url.searchParams.get("a") || "");
      const b = this.proxy.getExchangeById(url.searchParams.get("b") || "");
      if (!a || !b) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Both exchange IDs a and b must exist" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(diffExchanges(a, b), null, 2));
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  }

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

  close() {
    this.proxy.off("exchange", this._onExchange);
    this.proxy.off("ws-frame", this._onWsFrame);
    for (const res of this.sseClients) {
      try { res.end(); } catch { /* ignore */ }
    }
    this.sseClients.clear();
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
