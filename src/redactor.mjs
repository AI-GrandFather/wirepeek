/**
 * Configurable secret and PII redactor for captured HTTP/WebSocket traffic.
 * Scrubs sensitive headers, query parameters, JWTs, Bearer tokens, emails,
 * and Luhn-valid credit card numbers before HAR export or trace sharing.
 */

export const DEFAULT_SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "api-key",
  "x-csrf-token",
  "x-xsrf-token",
  "x-session-token",
]);

export const DEFAULT_SENSITIVE_KEYS = new Set([
  "password",
  "passwd",
  "secret",
  "token",
  "apikey",
  "api_key",
  "accesstoken",
  "access_token",
  "refreshtoken",
  "refresh_token",
  "idtoken",
  "id_token",
  "privatekey",
  "private_key",
  "clientsecret",
  "client_secret",
  "creditcard",
  "credit_card",
  "cardnumber",
  "card_number",
  "cvv",
  "cvc",
  "ssn",
  "authorization",
]);

export const DEFAULT_SENSITIVE_QUERY_PARAMS = new Set([
  "api_key",
  "apikey",
  "token",
  "access_token",
  "refresh_token",
  "secret",
  "password",
  "passwd",
  "auth",
  "key",
  "signature",
  "sig",
]);

const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g;
const BEARER_RE = /\b(Bearer)\s+([A-Za-z0-9._~+/=-]{8,})/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]*?){13,19}\b/g;

/**
 * Standard Luhn checksum check so numeric IDs/timestamps are not misclassified as cards.
 * @param {string} digits
 * @returns {boolean}
 */
export function isLuhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  let sum = 0;
  let doubleNext = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (doubleNext) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleNext = !doubleNext;
  }
  return sum % 10 === 0;
}

/**
 * Redact secrets and PII from a raw string.
 * @param {string} input
 * @param {object} [opts]
 * @returns {string}
 */
export function redactString(input, opts = {}) {
  if (typeof input !== "string" || input.length === 0) return input;
  const {
    redactJwt = true,
    redactBearer = true,
    redactEmail = true,
    redactCard = true,
    customPatterns = [],
  } = opts;

  let out = input;

  if (redactJwt) {
    out = out.replace(JWT_RE, "[REDACTED_JWT]");
  }
  if (redactBearer) {
    out = out.replace(BEARER_RE, "$1 [REDACTED]");
  }
  if (redactEmail) {
    out = out.replace(EMAIL_RE, "[REDACTED_EMAIL]");
  }
  if (redactCard) {
    out = out.replace(CARD_CANDIDATE_RE, (match) => {
      const digits = match.replace(/[ -]/g, "");
      return isLuhnValid(digits) ? "[REDACTED_CARD]" : match;
    });
  }
  for (const pattern of customPatterns) {
    if (pattern instanceof RegExp) {
      out = out.replace(pattern, "[REDACTED]");
    }
  }
  return out;
}

/**
 * Redact sensitive query parameters in a URL string.
 * @param {string} rawUrl
 * @param {object} [opts]
 * @returns {string}
 */
export function redactUrl(rawUrl, opts = {}) {
  if (typeof rawUrl !== "string") return rawUrl;
  const sensitiveParams = opts.sensitiveQueryParams
    ? new Set([...DEFAULT_SENSITIVE_QUERY_PARAMS, ...opts.sensitiveQueryParams.map((k) => k.toLowerCase())])
    : DEFAULT_SENSITIVE_QUERY_PARAMS;
  try {
    const u = new URL(rawUrl);
    if (u.password) u.password = "[REDACTED]";
    if (u.username) u.username = "[REDACTED]";
    for (const key of [...u.searchParams.keys()]) {
      if (sensitiveParams.has(key.toLowerCase())) {
        u.searchParams.set(key, "[REDACTED]");
      } else {
        const vals = u.searchParams.getAll(key);
        u.searchParams.delete(key);
        for (const v of vals) {
          u.searchParams.append(key, redactString(v, opts));
        }
      }
    }
    return u.toString();
  } catch {
    return redactString(rawUrl, opts);
  }
}

/**
 * Redact HTTP headers object.
 * @param {Record<string, string | string[]>} headers
 * @param {object} [opts]
 * @returns {Record<string, string | string[]>}
 */
export function redactHeaders(headers, opts = {}) {
  if (!headers || typeof headers !== "object") return headers;
  const sensitiveHeaders = opts.sensitiveHeaders
    ? new Set([...DEFAULT_SENSITIVE_HEADERS, ...opts.sensitiveHeaders.map((h) => h.toLowerCase())])
    : DEFAULT_SENSITIVE_HEADERS;

  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (sensitiveHeaders.has(lower)) {
      if (lower === "authorization" && typeof v === "string" && /^Bearer\s+/i.test(v)) {
        out[k] = "Bearer [REDACTED]";
      } else if (Array.isArray(v)) {
        out[k] = v.map(() => "[REDACTED]");
      } else {
        out[k] = "[REDACTED]";
      }
    } else if (Array.isArray(v)) {
      out[k] = v.map((item) => (typeof item === "string" ? redactString(item, opts) : item));
    } else if (typeof v === "string") {
      out[k] = redactString(v, opts);
    } else {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Recursively redact sensitive keys and string values inside a JSON-compatible object.
 * @param {any} value
 * @param {object} [opts]
 * @returns {any}
 */
export function redactObject(value, opts = {}) {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return redactString(value, opts);
  if (Array.isArray(value)) return value.map((item) => redactObject(item, opts));
  if (typeof value !== "object") return value;

  const sensitiveKeys = opts.sensitiveKeys
    ? new Set([...DEFAULT_SENSITIVE_KEYS, ...opts.sensitiveKeys.map((k) => k.toLowerCase())])
    : DEFAULT_SENSITIVE_KEYS;

  const out = {};
  for (const [k, v] of Object.entries(value)) {
    const normKey = k.toLowerCase().replace(/-/g, "_");
    if (sensitiveKeys.has(normKey)) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redactObject(v, opts);
    }
  }
  return out;
}

/**
 * Return a deep-cloned, redacted copy of a captured exchange.
 * @param {object} exchange
 * @param {object} [opts]
 * @returns {object}
 */
export function redactExchange(exchange, opts = {}) {
  const clone = structuredClone(exchange);
  clone.url = redactUrl(clone.url, opts);

  if (clone.query && typeof clone.query === "object") {
    const sensitiveParams = opts.sensitiveQueryParams
      ? new Set([...DEFAULT_SENSITIVE_QUERY_PARAMS, ...opts.sensitiveQueryParams.map((k) => k.toLowerCase())])
      : DEFAULT_SENSITIVE_QUERY_PARAMS;
    for (const [k, v] of Object.entries(clone.query)) {
      if (sensitiveParams.has(k.toLowerCase())) {
        clone.query[k] = Array.isArray(v) ? v.map(() => "[REDACTED]") : "[REDACTED]";
      } else if (Array.isArray(v)) {
        clone.query[k] = v.map((item) => redactString(String(item), opts));
      } else {
        clone.query[k] = redactString(String(v), opts);
      }
    }
  }

  for (const side of ["request", "response"]) {
    if (!clone[side]) continue;
    clone[side].headers = redactHeaders(clone[side].headers, opts);
    if (clone[side].json !== undefined) {
      clone[side].json = redactObject(clone[side].json, opts);
      if (clone[side].bodyEncoding === "utf8" && typeof clone[side].body === "string") {
        clone[side].body = JSON.stringify(clone[side].json);
      }
    } else if (clone[side].bodyEncoding === "utf8" && typeof clone[side].body === "string") {
      clone[side].body = redactString(clone[side].body, opts);
    }
  }

  if (Array.isArray(clone.wsFrames)) {
    for (const frame of clone.wsFrames) {
      if (frame.opcodeName === "text" && typeof frame.payload === "string") {
        try {
          const parsed = JSON.parse(frame.payload);
          frame.payload = JSON.stringify(redactObject(parsed, opts));
        } catch {
          frame.payload = redactString(frame.payload, opts);
        }
      }
    }
  }

  return clone;
}
