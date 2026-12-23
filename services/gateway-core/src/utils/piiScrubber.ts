import net from 'node:net';

const SENSITIVE_KEYS = [
  'password',
  'passwd',
  'pass',
  'token',
  'auth',
  'authorization',
  'cookie',
  'set-cookie',
  'secret',
  'credit_card',
  'creditcard',
  'card_number',
  'cardnumber',
  'ssn',
  'cvv',
  'api_key',
  'apikey',
  'x-api-key',
  'x-aegis-api-key',
  'webhook',
  'slackwebhookurl',
  'discordwebhookurl'
];

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_SCRUB_DEPTH = 6;
const MAX_SCRUB_KEYS = 32;

// Quoted credential assignments (including multi-word values with spaces/escapes)
const SENSITIVE_QUOTED_REGEX = new RegExp(
  `(["']?(?:${SENSITIVE_KEYS.join('|')})["']?\\s*[:=]\\s*)(["'])(?:\\\\.|(?!\\2).)*\\2`,
  'gi'
);

// Unquoted credential assignments (redacts full multi-word value up to delimiter/newline)
const SENSITIVE_STRING_REGEX = new RegExp(
  `(["']?(?:${SENSITIVE_KEYS.join('|')})["']?\\s*[:=]\\s*)([^,&;\\r\\n\\}]+)`,
  'gi'
);

// Redact supported AegisGate API-key formats (32-byte 64-hex and legacy 24-byte 48-hex)
// anywhere in strings — including inside JSON property names or adjacent to other characters.
const AEGIS_API_KEY_REGEX = /ag_live_(?:[0-9a-f]{64}|[0-9a-f]{48})/gi;

const BEARER_TOKEN_REGEX = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const JWT_REGEX = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const WEBHOOK_URL_REGEX = /https?:\/\/(?:hooks\.slack\.com|(?:\w+\.)?discord(?:app)?\.com\/api\/webhooks)\/[^\s"'<>]+/gi;
const WEBHOOK_HOST_REGEX = /(?:hooks\.slack\.com|discord(?:app)?\.com\/api\/webhooks)/i;

const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/gi;
const CARD_REGEX = /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/g;
const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;

const isSensitiveKey = (key: string): boolean => {
  const lowerKey = key.toLowerCase();
  return SENSITIVE_KEYS.some((sensitive) => lowerKey === sensitive || lowerKey.includes(sensitive));
};

function boundedDecode(input: string, maxPasses = 2): string {
  let current = input;
  for (let i = 0; i < maxPasses; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) break;
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

function tryBase64DecodeCandidate(input: string): string | null {
  if (!/^[A-Za-z0-9+/=_-]{24,}$/.test(input)) return null;
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = Buffer.from(normalized, 'base64').toString('utf8');
    if (/^[\x20-\x7e]+$/.test(decoded)) return decoded;
  } catch {
    // ignore invalid base64
  }
  return null;
}

export function containsSensitiveCredential(input: string): boolean {
  if (!input) return false;
  const decoded = boundedDecode(input, 2);
  const candidates = [input, decoded];
  for (const c of candidates) {
    if (
      /ag_live_(?:[0-9a-f]{64}|[0-9a-f]{48})/i.test(c) ||
      WEBHOOK_HOST_REGEX.test(c) ||
      /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/i.test(c) ||
      /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/.test(c) ||
      /(?:^|[/?&;\s])(?:api_?key|token|secret|password|passwd|authorization|cookie)\s*[:=]/i.test(c)
    ) {
      return true;
    }
  }
  // Check URL path segments that may contain base64-encoded credentials
  for (const seg of decoded.split('/')) {
    if (seg.length >= 24) {
      const b64 = tryBase64DecodeCandidate(seg);
      if (b64 && containsSensitiveCredential(b64)) {
        return true;
      }
    }
  }
  return false;
}

function redactBase64Tokens(input: string): string {
  return input.replace(/[A-Za-z0-9+/=_-]{24,}/g, (token) => {
    const decoded = tryBase64DecodeCandidate(token);
    if (decoded && containsSensitiveCredential(decoded)) {
      return '[REDACTED_ENCODED_CREDENTIAL]';
    }
    return token;
  });
}

export function scrubString(input: string): string {
  let result = input;
  result = result.replace(AEGIS_API_KEY_REGEX, '[REDACTED_API_KEY]');
  result = result.replace(WEBHOOK_URL_REGEX, '[REDACTED_WEBHOOK_URL]');
  result = result.replace(BEARER_TOKEN_REGEX, 'Bearer [REDACTED_TOKEN]');
  result = result.replace(JWT_REGEX, '[REDACTED_JWT]');
  result = result.replace(SSN_REGEX, '[REDACTED_SSN]');
  result = result.replace(CARD_REGEX, '[REDACTED_CARD]');
  result = result.replace(EMAIL_REGEX, '[REDACTED_EMAIL]');
  result = result.replace(SENSITIVE_QUOTED_REGEX, '$1$2[REDACTED]$2');
  result = result.replace(SENSITIVE_STRING_REGEX, '$1[REDACTED]');
  result = redactBase64Tokens(result);
  // Redact residual webhook host fragments even if URL scheme was stripped/encoded
  if (WEBHOOK_HOST_REGEX.test(result)) {
    result = result.replace(WEBHOOK_HOST_REGEX, '[REDACTED_WEBHOOK_URL]');
  }
  return result;
}

/**
 * Strips query/fragment, checks encoded forms for embedded credentials, and scrubs free text.
 * Returns '[REDACTED_PATH]' if an encoded or raw credential is detected in the path.
 */
export function sanitizePathForTelemetry(rawPath: string): string {
  if (typeof rawPath !== 'string' || rawPath.length === 0) return '/';
  const qIdx = rawPath.indexOf('?');
  const hIdx = rawPath.indexOf('#');
  let cut = rawPath.length;
  if (qIdx >= 0 && qIdx < cut) cut = qIdx;
  if (hIdx >= 0 && hIdx < cut) cut = hIdx;
  const cleaned = rawPath.slice(0, cut).trim();
  if (!cleaned) return '/';
  if (containsSensitiveCredential(cleaned)) {
    return '/[REDACTED_PATH]';
  }
  return scrubString(cleaned);
}

/**
 * Returns true only if a caller-supplied request ID is safe ASCII and contains no credential pattern.
 */
export function isSafeTelemetryRequestId(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(raw)) return false;
  if (containsSensitiveCredential(raw)) return false;
  if (scrubString(raw) !== raw) return false;
  return true;
}

/**
 * R36: Deterministic safe request ID — replaces unsafe/credential-bearing IDs
 * with the stable validated eventId so repeated sanitization produces identical fingerprints.
 */
export function deriveDeterministicRequestId(raw: unknown, stableFallbackEventId: string): string {
  return isSafeTelemetryRequestId(raw) ? raw : stableFallbackEventId;
}

/**
 * R36: Validate clientIp as a legitimate IPv4/IPv6 representation (or fixed sentinel).
 */
export function sanitizeClientIpForTelemetry(raw: unknown): string {
  if (typeof raw !== 'string') return 'unknown-client';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64 || trimmed.includes('%')) return 'unknown-client';
  if (containsSensitiveCredential(trimmed)) return 'unknown-client';
  const ipCandidate = trimmed.endsWith('/64') ? trimmed.slice(0, -3) : trimmed;
  if (net.isIP(ipCandidate) === 0) return 'unknown-client';
  return trimmed;
}

function sanitizeInternal(data: any, depth: number): any {
  if (depth > MAX_SCRUB_DEPTH) {
    // R36: Never fall back to raw values on excessive depth; omit deep branch safely.
    throw new Error('Payload nesting depth exceeded');
  }
  if (data === null || data === undefined) {
    return data;
  }

  if (typeof data === 'string') {
    const trimmed = data.trim();
    if (
      trimmed.startsWith('{') ||
      trimmed.startsWith('[') ||
      trimmed.endsWith('}') ||
      trimmed.endsWith(']')
    ) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(data);
      } catch {
        // Omit malformed structured previews when safe sanitization cannot be guaranteed.
        throw new Error('Malformed structured payload omitted for privacy');
      }
      // Structured sanitization failure MUST propagate (never fall back to raw content)
      const sanitized = sanitizeInternal(parsed, depth + 1);
      return scrubString(JSON.stringify(sanitized));
    }

    const decoded = boundedDecode(data, 2);
    if (decoded !== data && containsSensitiveCredential(decoded)) {
      return '[REDACTED_ENCODED_CONTENT]';
    }
    return scrubString(data);
  }

  if (Array.isArray(data)) {
    return data.slice(0, MAX_SCRUB_KEYS).map((item) => sanitizeInternal(item, depth + 1));
  }

  if (typeof data === 'object') {
    const sanitizedObj: Record<string, any> = {};
    let count = 0;
    for (const [key, value] of Object.entries(data)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      if (count >= MAX_SCRUB_KEYS) break;
      count += 1;
      // Omit credential-bearing (including encoded) property names instead of retaining them.
      if (containsSensitiveCredential(key)) continue;
      const scrubbedKey = scrubString(key);
      if (isSensitiveKey(key)) {
        sanitizedObj[scrubbedKey] = '[REDACTED]';
      } else {
        sanitizedObj[scrubbedKey] = sanitizeInternal(value, depth + 1);
      }
    }
    return sanitizedObj;
  }

  return data;
}

export function sanitizePayload(data: any): any {
  return sanitizeInternal(data, 0);
}
