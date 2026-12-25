/**
 * Structural JSON, header, status, and timing diff engine
 * for comparing two captured HTTP exchanges (e.g. original vs replayed).
 */

function valueType(v) {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
}

/**
 * Recursively diff two JSON values.
 * @param {any} a
 * @param {any} b
 * @param {string} [path="$"]
 * @returns {Array<{path: string, kind: "added"|"removed"|"changed"|"type_changed", before?: any, after?: any}>}
 */
export function diffJson(a, b, path = "$") {
  const changes = [];
  const typeA = valueType(a);
  const typeB = valueType(b);

  if (typeA !== typeB) {
    changes.push({ path, kind: "type_changed", before: a, after: b });
    return changes;
  }

  if (typeA === "array") {
    const maxLen = Math.max(a.length, b.length);
    for (let i = 0; i < maxLen; i++) {
      const elemPath = `${path}[${i}]`;
      if (i >= a.length) {
        changes.push({ path: elemPath, kind: "added", after: b[i] });
      } else if (i >= b.length) {
        changes.push({ path: elemPath, kind: "removed", before: a[i] });
      } else {
        changes.push(...diffJson(a[i], b[i], elemPath));
      }
    }
    return changes;
  }

  if (typeA === "object") {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    for (const key of [...keys].sort()) {
      const keyPath = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)
        ? `${path}.${key}`
        : `${path}[${JSON.stringify(key)}]`;
      if (!(key in a)) {
        changes.push({ path: keyPath, kind: "added", after: b[key] });
      } else if (!(key in b)) {
        changes.push({ path: keyPath, kind: "removed", before: a[key] });
      } else {
        changes.push(...diffJson(a[key], b[key], keyPath));
      }
    }
    return changes;
  }

  if (!Object.is(a, b)) {
    changes.push({ path, kind: "changed", before: a, after: b });
  }
  return changes;
}

function normalizeHeaderMap(headers = {}) {
  const map = {};
  for (const [k, v] of Object.entries(headers || {})) {
    map[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  }
  return map;
}

/**
 * Diff two header maps case-insensitively.
 * @param {Record<string, string | string[]>} headersA
 * @param {Record<string, string | string[]>} headersB
 * @param {object} [opts]
 */
export function diffHeaders(headersA, headersB, opts = {}) {
  const ignore = new Set((opts.ignoreHeaders || ["date", "etag", "x-request-id"]).map((h) => h.toLowerCase()));
  const a = normalizeHeaderMap(headersA);
  const b = normalizeHeaderMap(headersB);
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  const changes = [];

  for (const k of [...keys].sort()) {
    if (ignore.has(k)) continue;
    if (!(k in a)) {
      changes.push({ header: k, kind: "added", after: b[k] });
    } else if (!(k in b)) {
      changes.push({ header: k, kind: "removed", before: a[k] });
    } else if (a[k] !== b[k]) {
      changes.push({ header: k, kind: "changed", before: a[k], after: b[k] });
    }
  }
  return changes;
}

function tryParseJson(side) {
  if (!side) return { ok: false };
  if (side.json !== undefined) return { ok: true, value: side.json };
  if (side.bodyEncoding === "utf8" && typeof side.body === "string" && side.body.trim().length > 0) {
    try {
      return { ok: true, value: JSON.parse(side.body) };
    } catch {
      return { ok: false };
    }
  }
  return { ok: false };
}

/**
 * Compare two captured HTTP exchanges (status, response headers, timing, and body).
 * @param {object} a
 * @param {object} b
 * @param {object} [opts]
 */
export function diffExchanges(a, b, opts = {}) {
  const statusA = a?.response?.status ?? null;
  const statusB = b?.response?.status ?? null;
  const status = {
    before: statusA,
    after: statusB,
    changed: statusA !== statusB,
  };

  const headers = diffHeaders(a?.response?.headers, b?.response?.headers, opts);

  const timing = {
    beforeTtfbMs: a?.timing?.ttfbMs ?? null,
    afterTtfbMs: b?.timing?.ttfbMs ?? null,
    ttfbDeltaMs:
      a?.timing?.ttfbMs != null && b?.timing?.ttfbMs != null
        ? Number((b.timing.ttfbMs - a.timing.ttfbMs).toFixed(2))
        : null,
    beforeTotalMs: a?.timing?.totalMs ?? null,
    afterTotalMs: b?.timing?.totalMs ?? null,
    totalDeltaMs:
      a?.timing?.totalMs != null && b?.timing?.totalMs != null
        ? Number((b.timing.totalMs - a.timing.totalMs).toFixed(2))
        : null,
  };

  const jsonA = tryParseJson(a?.response);
  const jsonB = tryParseJson(b?.response);

  let bodyKind = "none";
  let bodyChanges = [];

  if (jsonA.ok && jsonB.ok) {
    bodyKind = "json";
    bodyChanges = diffJson(jsonA.value, jsonB.value, "$");
  } else {
    const textA = a?.response?.body ?? "";
    const textB = b?.response?.body ?? "";
    if (textA !== textB) {
      bodyKind = "text";
      const linesA = textA.split("\n");
      const linesB = textB.split("\n");
      const max = Math.max(linesA.length, linesB.length);
      for (let i = 0; i < max; i++) {
        if (linesA[i] !== linesB[i]) {
          bodyChanges.push({
            path: `line:${i + 1}`,
            kind: linesA[i] === undefined ? "added" : linesB[i] === undefined ? "removed" : "changed",
            before: linesA[i],
            after: linesB[i],
          });
        }
      }
    }
  }

  const identical = !status.changed && headers.length === 0 && bodyChanges.length === 0;

  return {
    identical,
    status,
    timing,
    headers,
    bodyKind,
    bodyChanges,
    summary: {
      statusChanged: status.changed,
      headerChanges: headers.length,
      bodyChanges: bodyChanges.length,
    },
  };
}

/**
 * Format a diff result as human-readable CLI output.
 * @param {ReturnType<typeof diffExchanges>} diff
 * @returns {string}
 */
export function formatDiffText(diff) {
  const lines = [];
  if (diff.identical) {
    lines.push("No structural differences found (status, headers, and body match).");
  } else {
    lines.push(
      `Differences: status=${diff.status.changed ? `${diff.status.before} -> ${diff.status.after}` : "same"}, headers=${diff.headers.length}, body=${diff.bodyChanges.length}`
    );
  }

  if (diff.timing.totalDeltaMs !== null) {
    const sign = diff.timing.totalDeltaMs >= 0 ? "+" : "";
    lines.push(`Timing: ${diff.timing.beforeTotalMs}ms -> ${diff.timing.afterTotalMs}ms (${sign}${diff.timing.totalDeltaMs}ms)`);
  }

  if (diff.headers.length > 0) {
    lines.push("\nHeader changes:");
    for (const h of diff.headers) {
      if (h.kind === "added") lines.push(`  + ${h.header}: ${h.after}`);
      else if (h.kind === "removed") lines.push(`  - ${h.header}: ${h.before}`);
      else lines.push(`  ~ ${h.header}: ${h.before} -> ${h.after}`);
    }
  }

  if (diff.bodyChanges.length > 0) {
    lines.push(`\nBody changes (${diff.bodyKind}):`);
    for (const c of diff.bodyChanges) {
      if (c.kind === "added") lines.push(`  + ${c.path}: ${JSON.stringify(c.after)}`);
      else if (c.kind === "removed") lines.push(`  - ${c.path}: ${JSON.stringify(c.before)}`);
      else lines.push(`  ~ ${c.path}: ${JSON.stringify(c.before)} -> ${JSON.stringify(c.after)}`);
    }
  }

  return lines.join("\n");
}
