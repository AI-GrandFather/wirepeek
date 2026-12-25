/**
 * Structural JSON Schema, OpenAPI 3.1.0, and TypeScript interface inference engine.
 * - Parameterizes URLs (numeric IDs, UUIDs, Mongo ObjectIDs, hex hashes -> {id})
 * - Merges JSON samples with optional/nullable fields, union types, nested objects, arrays, and formats
 * - Emits valid OpenAPI 3.1.0 JSON/YAML and clean TypeScript interfaces
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MONGO_ID_RE = /^[0-9a-f]{24}$/i;
const NUMERIC_ID_RE = /^\d+$/;
const HEX_HASH_RE = /^(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{16,64}$/i;
const ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const EMAIL_RE = /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const URI_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;

/**
 * Detect whether a single URL path segment is a dynamic identifier.
 * @param {string} seg
 * @returns {{ isDynamic: boolean, schema?: object }}
 */
export function classifyPathSegment(seg) {
  if (!seg) return { isDynamic: false };
  if (NUMERIC_ID_RE.test(seg)) {
    return { isDynamic: true, schema: { type: "integer" } };
  }
  if (UUID_RE.test(seg)) {
    return { isDynamic: true, schema: { type: "string", format: "uuid" } };
  }
  if (MONGO_ID_RE.test(seg)) {
    return { isDynamic: true, schema: { type: "string", pattern: "^[0-9a-fA-F]{24}$" } };
  }
  if (HEX_HASH_RE.test(seg)) {
    return { isDynamic: true, schema: { type: "string" } };
  }
  return { isDynamic: false };
}

/**
 * Normalize a pathname by collapsing dynamic ID segments into {id} (or {id2}, ... if multiple).
 * @param {string} pathname
 * @returns {{ template: string, params: Array<{ name: string, value: string, schema: object }> }}
 */
export function normalizePath(pathname) {
  const clean = pathname || "/";
  const parts = clean.split("/");
  const params = [];
  let paramCount = 0;

  const normalized = parts.map((seg) => {
    const info = classifyPathSegment(seg);
    if (!info.isDynamic) return seg;
    paramCount += 1;
    const name = paramCount === 1 ? "id" : `id${paramCount}`;
    params.push({ name, value: seg, schema: info.schema });
    return `{${name}}`;
  });

  return {
    template: normalized.join("/") || "/",
    params,
  };
}

/**
 * Detect JSON Schema string format for a string value.
 * @param {string} str
 * @returns {string | undefined}
 */
export function detectStringFormat(str) {
  if (UUID_RE.test(str)) return "uuid";
  if (ISO_DATETIME_RE.test(str)) return "date-time";
  if (EMAIL_RE.test(str)) return "email";
  if (URI_RE.test(str)) return "uri";
  return undefined;
}

/**
 * Infer a JSON Schema (2020-12 / OpenAPI 3.1) from a single JS value.
 * @param {any} value
 * @returns {object}
 */
export function inferSchemaFromValue(value) {
  if (value === null) {
    return { type: "null" };
  }
  if (typeof value === "boolean") {
    return { type: "boolean" };
  }
  if (typeof value === "number") {
    return { type: Number.isInteger(value) ? "integer" : "number" };
  }
  if (typeof value === "string") {
    const format = detectStringFormat(value);
    return format ? { type: "string", format } : { type: "string" };
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return { type: "array", items: {} };
    }
    let itemSchema = inferSchemaFromValue(value[0]);
    for (let i = 1; i < value.length; i++) {
      itemSchema = mergeSchemas(itemSchema, inferSchemaFromValue(value[i]));
    }
    return { type: "array", items: itemSchema };
  }
  if (typeof value === "object") {
    const properties = {};
    const required = [];
    for (const key of Object.keys(value).sort()) {
      properties[key] = inferSchemaFromValue(value[key]);
      required.push(key);
    }
    const schema = { type: "object", properties };
    if (required.length > 0) schema.required = required;
    return schema;
  }
  return {};
}

function isEmptySchema(s) {
  return s && typeof s === "object" && Object.keys(s).length === 0;
}

function schemaKey(s) {
  return JSON.stringify(s);
}

function flattenAnyOf(schema) {
  if (Array.isArray(schema.anyOf)) return schema.anyOf;
  return [schema];
}

function isPrimitiveType(t) {
  return t === "string" || t === "number" || t === "integer" || t === "boolean" || t === "null";
}

function normalizeTypes(typeField) {
  if (!typeField) return [];
  return Array.isArray(typeField) ? typeField : [typeField];
}

/**
 * Merge two JSON Schemas (OpenAPI 3.1 / JSON Schema 2020-12) into a unified schema.
 * Handles nullable fields, integer+number widening, optional properties, arrays, and unions.
 * @param {object} a
 * @param {object} b
 * @returns {object}
 */
export function mergeSchemas(a, b) {
  if (!a || isEmptySchema(a)) return structuredClone(b || {});
  if (!b || isEmptySchema(b)) return structuredClone(a);
  if (schemaKey(a) === schemaKey(b)) return structuredClone(a);

  // If either is an anyOf union, merge variants pairwise
  if (a.anyOf || b.anyOf) {
    const variants = [...flattenAnyOf(a), ...flattenAnyOf(b)];
    return mergeVariantList(variants);
  }

  const typesA = normalizeTypes(a.type);
  const typesB = normalizeTypes(b.type);

  // Both objects (possibly nullable)
  const hasObjA = typesA.includes("object");
  const hasObjB = typesB.includes("object");
  if (hasObjA && hasObjB && typesA.every((t) => t === "object" || t === "null") && typesB.every((t) => t === "object" || t === "null")) {
    const nullable = typesA.includes("null") || typesB.includes("null");
    const propsA = a.properties || {};
    const propsB = b.properties || {};
    const allKeys = new Set([...Object.keys(propsA), ...Object.keys(propsB)]);
    const properties = {};
    for (const k of [...allKeys].sort()) {
      if (k in propsA && k in propsB) {
        properties[k] = mergeSchemas(propsA[k], propsB[k]);
      } else if (k in propsA) {
        properties[k] = structuredClone(propsA[k]);
      } else {
        properties[k] = structuredClone(propsB[k]);
      }
    }
    const reqA = new Set(a.required || []);
    const reqB = new Set(b.required || []);
    const required = [...reqA].filter((k) => reqB.has(k)).sort();
    const out = { type: nullable ? ["object", "null"] : "object", properties };
    if (required.length > 0) out.required = required;
    return out;
  }

  // Object + null -> nullable object
  if (hasObjA && typesB.length === 1 && typesB[0] === "null") {
    const out = structuredClone(a);
    out.type = ["object", "null"];
    return out;
  }
  if (hasObjB && typesA.length === 1 && typesA[0] === "null") {
    const out = structuredClone(b);
    out.type = ["object", "null"];
    return out;
  }

  // Both arrays (possibly nullable)
  const hasArrA = typesA.includes("array");
  const hasArrB = typesB.includes("array");
  if (hasArrA && hasArrB && typesA.every((t) => t === "array" || t === "null") && typesB.every((t) => t === "array" || t === "null")) {
    const nullable = typesA.includes("null") || typesB.includes("null");
    return {
      type: nullable ? ["array", "null"] : "array",
      items: mergeSchemas(a.items || {}, b.items || {}),
    };
  }

  // Array + null -> nullable array
  if (hasArrA && typesB.length === 1 && typesB[0] === "null") {
    const out = structuredClone(a);
    out.type = ["array", "null"];
    return out;
  }
  if (hasArrB && typesA.length === 1 && typesA[0] === "null") {
    const out = structuredClone(b);
    out.type = ["array", "null"];
    return out;
  }

  // Both primitive sets
  if (typesA.length > 0 && typesB.length > 0 && typesA.every(isPrimitiveType) && typesB.every(isPrimitiveType)) {
    const combined = new Set([...typesA, ...typesB]);
    if (combined.has("integer") && combined.has("number")) {
      combined.delete("integer");
    }
    const typeList = [...combined].sort((x, y) => (x === "null" ? 1 : y === "null" ? -1 : x.localeCompare(y)));
    const out = { type: typeList.length === 1 ? typeList[0] : typeList };

    // Keep format only if all string-bearing sides agree on the same format
    const strFormats = new Set();
    if (typesA.includes("string")) strFormats.add(a.format || "");
    if (typesB.includes("string")) strFormats.add(b.format || "");
    if (strFormats.size === 1) {
      const [fmt] = strFormats;
      if (fmt) out.format = fmt;
    }
    return out;
  }

  return mergeVariantList([a, b]);
}

function mergeVariantList(list) {
  const buckets = [];
  for (const raw of list) {
    if (!raw || isEmptySchema(raw)) continue;
    const item = structuredClone(raw);
    const t = normalizeTypes(item.type);
    const idx = buckets.findIndex((existing) => {
      const et = normalizeTypes(existing.type);
      if (et.includes("object") && t.includes("object")) return true;
      if (et.includes("array") && t.includes("array")) return true;
      if (et.every(isPrimitiveType) && t.every(isPrimitiveType)) return true;
      return schemaKey(existing) === schemaKey(item);
    });
    if (idx >= 0) {
      buckets[idx] = mergeSchemas(buckets[idx], item);
    } else {
      buckets.push(item);
    }
  }
  if (buckets.length === 0) return {};
  if (buckets.length === 1) return buckets[0];
  return { anyOf: buckets };
}

function makeOperationId(method, template) {
  const segments = template
    .split("/")
    .filter(Boolean)
    .map((seg) => {
      if (seg.startsWith("{") && seg.endsWith("}")) {
        const name = seg.slice(1, -1);
        return "By" + name.charAt(0).toUpperCase() + name.slice(1);
      }
      return seg
        .replace(/[^A-Za-z0-9]+/g, " ")
        .trim()
        .split(/\s+/)
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())
        .join("");
    });
  return method.toLowerCase() + (segments.join("") || "Root");
}

function parseContentType(headers = {}) {
  for (const [k, v] of Object.entries(headers || {})) {
    if (k.toLowerCase() === "content-type") {
      const raw = Array.isArray(v) ? v[0] : String(v);
      return raw.split(";")[0].trim().toLowerCase();
    }
  }
  return null;
}

function inferQueryParamSchema(val) {
  const s = String(val);
  if (s === "true" || s === "false") return { type: "boolean" };
  if (/^-?\d+$/.test(s)) return { type: "integer" };
  if (/^-?\d+\.\d+$/.test(s)) return { type: "number" };
  return inferSchemaFromValue(s);
}

/**
 * Generate a valid OpenAPI 3.1.0 specification object from captured exchanges.
 * @param {Array<object>} exchanges
 * @param {object} [opts]
 */
export function generateOpenApi(exchanges, opts = {}) {
  const {
    title = "Captured API",
    version = "1.0.0",
    description = "OpenAPI 3.1.0 specification inferred automatically by wirepeek from live HTTP traffic.",
  } = opts;

  const origins = new Set();
  /** @type {Map<string, Map<string, any>>} */
  const pathMap = new Map();

  for (const ex of exchanges) {
    if (ex.kind === "websocket") continue;
    let pathname = ex.pathname || "/";
    let queryEntries = [];
    try {
      const u = new URL(ex.url);
      origins.add(u.origin);
      pathname = u.pathname || "/";
      for (const [k, v] of u.searchParams.entries()) {
        queryEntries.push([k, v]);
      }
    } catch {
      if (ex.query && typeof ex.query === "object") {
        for (const [k, v] of Object.entries(ex.query)) {
          if (Array.isArray(v)) v.forEach((item) => queryEntries.push([k, String(item)]));
          else queryEntries.push([k, String(v)]);
        }
      }
    }

    const { template, params: pathParams } = normalizePath(pathname);
    const method = (ex.method || "GET").toLowerCase();

    if (!pathMap.has(template)) pathMap.set(template, new Map());
    const methodMap = pathMap.get(template);
    if (!methodMap.has(method)) {
      methodMap.set(method, {
        count: 0,
        pathParams: new Map(),
        queryParams: new Map(),
        requestBodies: new Map(),
        responses: new Map(),
      });
    }
    const op = methodMap.get(method);
    op.count += 1;

    for (const p of pathParams) {
      const prev = op.pathParams.get(p.name);
      op.pathParams.set(p.name, prev ? mergeSchemas(prev, p.schema) : p.schema);
    }

    const seenQueryInCall = new Set();
    for (const [k, v] of queryEntries) {
      seenQueryInCall.add(k);
      const qSchema = inferQueryParamSchema(v);
      const prev = op.queryParams.get(k);
      if (prev) {
        prev.schema = mergeSchemas(prev.schema, qSchema);
      } else {
        op.queryParams.set(k, { schema: qSchema, seenCount: 0 });
      }
    }
    for (const k of seenQueryInCall) {
      op.queryParams.get(k).seenCount += 1;
    }

    // Request body
    if (ex.request && ex.request.body && ex.request.body.length > 0) {
      const ct = parseContentType(ex.request.headers) || (ex.request.json !== undefined ? "application/json" : "text/plain");
      let reqSchema;
      if (ex.request.json !== undefined) {
        reqSchema = inferSchemaFromValue(ex.request.json);
      } else if (ct.includes("json")) {
        try {
          reqSchema = inferSchemaFromValue(JSON.parse(ex.request.body));
        } catch {
          reqSchema = { type: "string" };
        }
      } else {
        reqSchema = { type: "string" };
      }
      const prev = op.requestBodies.get(ct);
      op.requestBodies.set(ct, prev ? mergeSchemas(prev, reqSchema) : reqSchema);
    }

    // Response
    if (ex.response && ex.response.status) {
      const statusKey = String(ex.response.status);
      if (!op.responses.has(statusKey)) {
        op.responses.set(statusKey, {
          description: ex.response.statusText || `HTTP ${statusKey}`,
          content: new Map(),
        });
      }
      const respEntry = op.responses.get(statusKey);
      if (ex.response.body && ex.response.body.length > 0) {
        const ct = parseContentType(ex.response.headers) || (ex.response.json !== undefined ? "application/json" : "text/plain");
        let resSchema;
        if (ex.response.json !== undefined) {
          resSchema = inferSchemaFromValue(ex.response.json);
        } else if (ct.includes("json")) {
          try {
            resSchema = inferSchemaFromValue(JSON.parse(ex.response.body));
          } catch {
            resSchema = { type: "string" };
          }
        } else {
          resSchema = { type: "string" };
        }
        const prev = respEntry.content.get(ct);
        respEntry.content.set(ct, prev ? mergeSchemas(prev, resSchema) : resSchema);
      }
    }
  }

  const paths = {};
  for (const template of [...pathMap.keys()].sort()) {
    paths[template] = {};
    const methodMap = pathMap.get(template);
    for (const method of [...methodMap.keys()].sort()) {
      const op = methodMap.get(method);
      const operation = {
        operationId: makeOperationId(method, template),
        summary: `${method.toUpperCase()} ${template}`,
      };

      const parameters = [];
      for (const [name, schema] of op.pathParams.entries()) {
        parameters.push({ name, in: "path", required: true, schema });
      }
      for (const [name, info] of [...op.queryParams.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        parameters.push({
          name,
          in: "query",
          required: info.seenCount === op.count && op.count > 0,
          schema: info.schema,
        });
      }
      if (parameters.length > 0) operation.parameters = parameters;

      if (op.requestBodies.size > 0) {
        const content = {};
        for (const [ct, schema] of op.requestBodies.entries()) {
          content[ct] = { schema };
        }
        operation.requestBody = { required: true, content };
      }

      const responses = {};
      for (const [status, info] of [...op.responses.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
        const respObj = { description: info.description };
        if (info.content.size > 0) {
          respObj.content = {};
          for (const [ct, schema] of info.content.entries()) {
            respObj.content[ct] = { schema };
          }
        }
        responses[status] = respObj;
      }
      if (Object.keys(responses).length === 0) {
        responses["200"] = { description: "OK" };
      }
      operation.responses = responses;

      paths[template][method] = operation;
    }
  }

  return {
    openapi: "3.1.0",
    info: { title, version, description },
    servers: [...origins].sort().map((url) => ({ url })),
    paths,
  };
}

/**
 * Zero-dependency YAML serializer for OpenAPI 3.1 specs.
 * @param {any} value
 * @param {number} [indent=0]
 * @returns {string}
 */
export function toYaml(value, indent = 0) {
  const pad = "  ".repeat(indent);
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "number") return String(value);
  if (typeof value === "string") {
    if (
      value === "" ||
      /[:#{}[\],&*?|>!%@`"'\n\r]/.test(value) ||
      /^[-?\s]|\s$/.test(value) ||
      /^(true|false|null|yes|no|on|off|~|\d+(\.\d+)?)$/i.test(value)
    ) {
      return JSON.stringify(value);
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    return value
      .map((item) => {
        if (item !== null && typeof item === "object" && !Array.isArray(item) && Object.keys(item).length > 0) {
          const entries = Object.entries(item);
          const [firstKey, firstVal] = entries[0];
          const firstRendered = renderYamlPair(firstKey, firstVal, indent + 1);
          const rest = entries
            .slice(1)
            .map(([k, v]) => `${pad}  ${renderYamlPair(k, v, indent + 1)}`)
            .join("\n");
          return rest ? `${pad}- ${firstRendered}\n${rest}` : `${pad}- ${firstRendered}`;
        }
        const rendered = toYaml(item, indent + 1);
        return `${pad}- ${rendered.trimStart()}`;
      })
      .join("\n");
  }
  if (typeof value === "object") {
    const entries = Object.entries(value);
    if (entries.length === 0) return "{}";
    return entries.map(([k, v]) => `${pad}${renderYamlPair(k, v, indent)}`).join("\n");
  }
  return String(value);
}

function renderYamlPair(key, val, indent) {
  const safeKey = /^[A-Za-z0-9_.-]+$/.test(key) && !/^(true|false|null|yes|no|\d+)$/i.test(key)
    ? key
    : JSON.stringify(key);
  if (val !== null && typeof val === "object") {
    const isEmpty = Array.isArray(val) ? val.length === 0 : Object.keys(val).length === 0;
    if (isEmpty) return `${safeKey}: ${Array.isArray(val) ? "[]" : "{}"}`;
    return `${safeKey}:\n${toYaml(val, indent + 1)}`;
  }
  return `${safeKey}: ${toYaml(val, indent)}`;
}

/**
 * Convert a JSON Schema (OpenAPI 3.1) into an inline TypeScript type string.
 * @param {object} schema
 * @param {number} [indent=0]
 * @returns {string}
 */
export function schemaToTs(schema, indent = 0) {
  if (!schema || isEmptySchema(schema)) return "unknown";

  if (Array.isArray(schema.anyOf)) {
    return schema.anyOf.map((s) => schemaToTs(s, indent)).join(" | ");
  }

  const types = normalizeTypes(schema.type);
  if (types.length === 0) return "unknown";

  const nullable = types.includes("null");
  const nonNull = types.filter((t) => t !== "null");
  if (nonNull.length === 0) return "null";

  const parts = nonNull.map((t) => {
    if (t === "string") return "string";
    if (t === "integer" || t === "number") return "number";
    if (t === "boolean") return "boolean";
    if (t === "array") {
      const inner = schemaToTs(schema.items || {}, indent);
      const needsParens = inner.includes(" | ") || inner.includes("\n");
      return needsParens ? `(${inner})[]` : `${inner}[]`;
    }
    if (t === "object") {
      const props = schema.properties || {};
      const keys = Object.keys(props);
      if (keys.length === 0) return "Record<string, unknown>";
      const req = new Set(schema.required || []);
      const pad = "  ".repeat(indent + 1);
      const closePad = "  ".repeat(indent);
      const lines = keys.map((k) => {
        const safeProp = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? k : JSON.stringify(k);
        const opt = req.has(k) ? "" : "?";
        return `${pad}${safeProp}${opt}: ${schemaToTs(props[k], indent + 1)};`;
      });
      return `{\n${lines.join("\n")}\n${closePad}}`;
    }
    return "unknown";
  });

  if (nullable) parts.push("null");
  return parts.join(" | ");
}

function toPascalCase(str) {
  return str
    .replace(/[^A-Za-z0-9]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");
}

/**
 * Generate clean TypeScript interfaces and an ApiEndpoints map from captured exchanges.
 * @param {Array<object>} exchanges
 * @param {object} [opts]
 * @returns {string}
 */
export function generateTypeScriptTypes(exchanges, opts = {}) {
  const spec = generateOpenApi(exchanges, opts);
  const chunks = [
    "// Generated automatically by wirepeek from captured HTTP traffic",
    "// OpenAPI 3.1 structural inference — do not edit manually",
    "",
  ];

  const endpointEntries = [];

  for (const [template, methods] of Object.entries(spec.paths)) {
    for (const [method, op] of Object.entries(methods)) {
      const baseName = toPascalCase(op.operationId || `${method}_${template}`);
      const epFields = [];

      const pathParams = (op.parameters || []).filter((p) => p.in === "path");
      if (pathParams.length > 0) {
        const typeName = `${baseName}Params`;
        const fields = pathParams.map((p) => `  ${p.name}: ${schemaToTs(p.schema, 1)};`).join("\n");
        chunks.push(`export interface ${typeName} {\n${fields}\n}`, "");
        epFields.push(`    params: ${typeName};`);
      }

      const queryParams = (op.parameters || []).filter((p) => p.in === "query");
      if (queryParams.length > 0) {
        const typeName = `${baseName}Query`;
        const fields = queryParams
          .map((p) => {
            const safe = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(p.name) ? p.name : JSON.stringify(p.name);
            return `  ${safe}${p.required ? "" : "?"}: ${schemaToTs(p.schema, 1)};`;
          })
          .join("\n");
        chunks.push(`export interface ${typeName} {\n${fields}\n}`, "");
        epFields.push(`    query: ${typeName};`);
      }

      const reqJsonSchema = op.requestBody?.content?.["application/json"]?.schema;
      if (reqJsonSchema) {
        const typeName = `${baseName}Request`;
        if (reqJsonSchema.type === "object" && reqJsonSchema.properties) {
          const tsBody = schemaToTs(reqJsonSchema, 0);
          chunks.push(`export interface ${typeName} ${tsBody}`, "");
        } else {
          chunks.push(`export type ${typeName} = ${schemaToTs(reqJsonSchema, 0)};`, "");
        }
        epFields.push(`    request: ${typeName};`);
      }

      const responseMap = [];
      for (const [status, resp] of Object.entries(op.responses || {})) {
        const resJsonSchema = resp.content?.["application/json"]?.schema;
        if (resJsonSchema) {
          const typeName = `${baseName}Response${status}`;
          if (resJsonSchema.type === "object" && resJsonSchema.properties) {
            chunks.push(`export interface ${typeName} ${schemaToTs(resJsonSchema, 0)}`, "");
          } else {
            chunks.push(`export type ${typeName} = ${schemaToTs(resJsonSchema, 0)};`, "");
          }
          responseMap.push(`${status}: ${typeName}`);
        } else {
          responseMap.push(`${status}: void`);
        }
      }
      if (responseMap.length > 0) {
        epFields.push(`    responses: { ${responseMap.join("; ")} };`);
      }

      endpointEntries.push(`  ${JSON.stringify(`${method.toUpperCase()} ${template}`)}: {\n${epFields.join("\n")}\n  };`);
    }
  }

  chunks.push(`export interface ApiEndpoints {\n${endpointEntries.join("\n")}\n}`, "");
  return chunks.join("\n");
}
