import crypto from 'node:crypto';
import { validateHeaderName, validateHeaderValue } from 'node:http';
import type { NextFunction, Request, Response } from 'express';

import { redisClient } from '../config/redis.js';
import type { PublicCacheRoute } from '../utils/cachePolicy.js';
import { getOrSetRequestId, sendGatewayError } from '../utils/errors.js';
import { isAmbiguousPath, isReservedNamespacePath } from '../utils/routes.js';
import { validateTargetUrlWithDns, type SafeLookupOptions } from '../utils/ssrf.js';

export interface RouteCacheConfig {
  enabled: boolean;
  ttlSec?: number;
  allowedQueryParams?: string[];
}

export const CACHE_SLOT_COUNT = 128;
export const CACHE_KEY_NAMESPACE = 'cache:v4:slot:';
export const CACHE_MAX_BODY_BYTES = 256 * 1024; // 256 KiB
export const CACHE_MAX_HEADERS_BYTES = 8 * 1024; // 8 KiB
export const CACHE_MAX_ENCODED_BYTES = 384 * 1024; // 384 KiB
export const CACHE_MAX_KEY_BYTES = 512;
export const CACHE_MAX_TTL_SEC = 60;

export const MAX_CACHE_ATTEMPTS = 128;
export const MAX_CACHE_FLIGHTS = 64;
export const MAX_WAITERS_PER_KEY = 64;
export const MAX_TOTAL_WAITERS = 256;
export const MAX_PENDING_REDIS_WRITES = 64;
export const MAX_CAPTURE_BUDGET_BYTES = 16 * 1024 * 1024;
export const CACHE_WAITER_TIMEOUT_MS = 5000;

export const ALLOWED_REP_HEADERS = [
  'accept',
  'accept-language',
  'accept-encoding',
  'user-agent',
  'sec-fetch-mode',
  'sec-fetch-site',
  'sec-fetch-dest'
] as const;

const ALLOWED_REP_HEADER_SET = new Set<string>(ALLOWED_REP_HEADERS);

// R28: Content-Type and Content-Encoding are NOT ignored transport headers on GET.
const TRANSPORT_HEADERS = new Set<string>([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
  'expect',
  'x-aegis-api-key',
  'x-api-key'
]);

const SAFE_RESPONSE_HEADERS = new Set<string>([
  'content-type',
  'content-language',
  'content-length',
  'etag',
  'last-modified',
  'date',
  'age',
  'expires',
  'cache-control',
  'vary'
]);

const QUERY_PARAM_NAME_REGEX = /^[A-Za-z0-9._-]{1,64}$/;
const STRICT_BASE64_REGEX = /^[A-Za-z0-9+/]*={0,2}$/;

export interface StoredCacheEntry {
  v: 4;
  digest: string;
  statusCode: 200;
  headers: Record<string, string>;
  bodyBase64: string;
  initialAgeSec: number;
  storedAtMs: number;
  expiresAtMs: number;
}

export interface InMemoryCacheResult {
  digest: string;
  statusCode: 200;
  headers: Record<string, string>;
  body: Buffer;
  initialAgeSec: number;
  storedAtMs: number;
  expiresAtMs: number;
}

interface FlightEntry {
  digest: string;
  token: symbol;
  subscribers: Set<(result: InMemoryCacheResult | null) => void>;
  completedResult: InMemoryCacheResult | null;
  settled: boolean;
  timer: NodeJS.Timeout;
}

let activeCacheAttempts = 0;
let activeTotalWaiters = 0;
let activeCaptureBytes = 0;
let activePendingWrites = 0;
const inFlightFetches = new Map<string, FlightEntry>();

export function getCacheRuntimeCounters() {
  return {
    activeCacheAttempts,
    activeFlights: inFlightFetches.size,
    activeTotalWaiters,
    activeCaptureBytes,
    activePendingWrites
  };
}

export function resetCacheRuntimeForTest(): void {
  for (const [, flight] of inFlightFetches) {
    clearTimeout(flight.timer);
    if (!flight.settled) {
      flight.settled = true;
      for (const cb of [...flight.subscribers]) {
        flight.subscribers.delete(cb);
        cb(null);
      }
    }
  }
  inFlightFetches.clear();
  activeCacheAttempts = 0;
  activeTotalWaiters = 0;
  activeCaptureBytes = 0;
  activePendingWrites = 0;
}

export function reserveCaptureBytes(bytes: number): boolean {
  if (activeCaptureBytes + bytes > MAX_CAPTURE_BUDGET_BYTES) return false;
  activeCaptureBytes += bytes;
  return true;
}

export function releaseCaptureBytes(bytes: number): void {
  activeCaptureBytes = Math.max(0, activeCaptureBytes - bytes);
}

export function getCacheSlotKey(digestHex: string): string {
  const byteVal = parseInt(digestHex.slice(0, 2), 16);
  const slot = Number.isFinite(byteVal) ? byteVal % CACHE_SLOT_COUNT : 0;
  return `${CACHE_KEY_NAMESPACE}${slot}`;
}

export function splitRawTarget(rawUrl: string): { rawPath: string; rawQuery: string } | null {
  if (!rawUrl || !rawUrl.startsWith('/') || rawUrl.startsWith('//')) return null;
  if (rawUrl.includes('#') || /[\x00-\x1f\x7f\s\\]/.test(rawUrl)) return null;
  const qIndex = rawUrl.indexOf('?');
  const rawPath = qIndex >= 0 ? rawUrl.slice(0, qIndex) : rawUrl;
  const rawQuery = qIndex >= 0 ? rawUrl.slice(qIndex + 1) : '';
  if (rawPath.includes('//') || isAmbiguousPath(rawPath) || isReservedNamespacePath(rawPath)) return null;
  return { rawPath, rawQuery };
}

function validateRawQueryAgainstAllowlist(rawQuery: string, allowedParams: string[]): boolean {
  if (!rawQuery) return true;
  const allowedSet = new Set(allowedParams);
  const parts = rawQuery.split('&');
  for (const part of parts) {
    if (!part) return false;
    const eqIdx = part.indexOf('=');
    const rawKey = eqIdx >= 0 ? part.slice(0, eqIdx) : part;
    const rawVal = eqIdx >= 0 ? part.slice(eqIdx + 1) : '';
    if (!QUERY_PARAM_NAME_REGEX.test(rawKey) || !allowedSet.has(rawKey)) {
      return false;
    }
    if (/%/.test(rawVal)) {
      try {
        decodeURIComponent(rawVal);
      } catch {
        return false;
      }
    }
  }
  return true;
}

function hasDuplicateHeader(rawHeaders: string[], targetName: string): boolean {
  const lower = targetName.toLowerCase();
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if ((rawHeaders[i] || '').toLowerCase() === lower) {
      count++;
      if (count > 1) return true;
    }
  }
  return false;
}

export interface RequestEligibilityResult {
  eligible: true;
  route: PublicCacheRoute;
  digest: string;
  slotKey: string;
}

export interface RequestIneligibleResult {
  eligible: false;
  reason: string;
}

export function evaluateCacheRequestEligibility(req: Request): RequestEligibilityResult | RequestIneligibleResult {
  if (req.method !== 'GET') {
    return { eligible: false, reason: 'method_not_get' };
  }

  const rawBuf: Buffer | undefined = (req as any).rawBodyBuffer;
  if (rawBuf && rawBuf.length > 0) {
    return { eligible: false, reason: 'request_has_body' };
  }
  const cl = req.headers['content-length'];
  if (cl !== undefined && cl !== '0') {
    return { eligible: false, reason: 'declared_body' };
  }
  if (req.headers['transfer-encoding'] !== undefined) {
    return { eligible: false, reason: 'transfer_encoding' };
  }

  const routes = (req as any).publicCacheRoutes as PublicCacheRoute[] | undefined;
  const cacheRevision = String((req as any).cacheRevision || '');
  const projectId = String((req as any).projectId || '');
  const apiKeyVersion = Number((req as any).apiKeyVersion || 0);
  const targetUrl = String((req as any).targetUrl || '');

  if (!Array.isArray(routes) || routes.length === 0 || !cacheRevision || !projectId || !apiKeyVersion || !targetUrl) {
    return { eligible: false, reason: 'no_policy' };
  }

  let parsedTarget: URL;
  try {
    parsedTarget = new URL(targetUrl);
  } catch {
    return { eligible: false, reason: 'invalid_target' };
  }
  if (parsedTarget.search !== '') {
    return { eligible: false, reason: 'target_has_query' };
  }

  const split = splitRawTarget(req.originalUrl || req.url || '');
  if (!split) {
    return { eligible: false, reason: 'ambiguous_target' };
  }

  const matchedRoute = routes.find((r) => r.path === split.rawPath);
  if (!matchedRoute) {
    return { eligible: false, reason: 'route_not_configured' };
  }

  if (!validateRawQueryAgainstAllowlist(split.rawQuery, matchedRoute.allowedQueryParams)) {
    return { eligible: false, reason: 'query_not_allowed' };
  }

  const rawHeaders = Array.isArray(req.rawHeaders) ? req.rawHeaders : [];

  // R28: Bypass ambiguous Connection nominations (especially if nominating representation headers or host).
  const connectionNominated = new Set<string>();
  const rawConnection = req.headers['connection'];
  if (rawConnection) {
    const connStr = Array.isArray(rawConnection) ? rawConnection.join(',') : rawConnection;
    for (const token of connStr.split(',')) {
      const normalized = token.trim().toLowerCase();
      if (!normalized) continue;
      if (ALLOWED_REP_HEADER_SET.has(normalized) || normalized === 'host' || normalized === 'content-type' || normalized === 'content-encoding') {
        return { eligible: false, reason: `ambiguous_connection_${normalized}` };
      }
      connectionNominated.add(normalized);
    }
  }

  const repHeaderPairs: Array<[string, string]> = [];
  for (const key of Object.keys(req.headers)) {
    const lower = key.toLowerCase();
    if (
      lower === 'authorization' ||
      lower === 'cookie' ||
      lower === 'range' ||
      lower === 'cache-control' ||
      lower === 'pragma' ||
      lower === 'origin' ||
      lower === 'x-request-id' ||
      lower === 'content-type' ||
      lower === 'content-encoding' ||
      lower.startsWith('if-') ||
      lower.startsWith('x-forwarded-') ||
      lower.startsWith('x-user-') ||
      lower === 'forwarded' ||
      lower === 'x-real-ip'
    ) {
      return { eligible: false, reason: `forbidden_header_${lower}` };
    }

    if (ALLOWED_REP_HEADER_SET.has(lower)) {
      if (rawHeaders.length > 0 && hasDuplicateHeader(rawHeaders, lower)) {
        return { eligible: false, reason: `duplicate_header_${lower}` };
      }
      const val = req.headers[lower];
      if (Array.isArray(val)) {
        return { eligible: false, reason: `multi_header_${lower}` };
      }
      repHeaderPairs.push([lower, val ?? '']);
      continue;
    }

    if (TRANSPORT_HEADERS.has(lower) || connectionNominated.has(lower)) {
      continue;
    }

    return { eligible: false, reason: 'unknown_end_to_end_header' };
  }

  repHeaderPairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  const verifiedIpFull = String((req as any).clientIpFull || '');
  const proto = String(req.protocol || 'http');

  const identityTuple = JSON.stringify([
    'cache:v4',
    projectId,
    cacheRevision,
    apiKeyVersion,
    parsedTarget.toString(),
    'GET',
    split.rawPath,
    split.rawQuery,
    repHeaderPairs,
    verifiedIpFull,
    proto
  ]);

  if (Buffer.byteLength(identityTuple, 'utf8') > CACHE_MAX_KEY_BYTES) {
    return { eligible: false, reason: 'identity_too_large' };
  }

  const digest = crypto.createHash('sha256').update(identityTuple, 'utf8').digest('hex');
  return {
    eligible: true,
    route: matchedRoute,
    digest,
    slotKey: getCacheSlotKey(digest)
  };
}

function parseCacheControlDirectives(headerVal: string): Map<string, string | true> | null {
  const map = new Map<string, string | true>();
  const parts = headerVal.split(',');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    const name = (eqIdx >= 0 ? trimmed.slice(0, eqIdx) : trimmed).trim().toLowerCase();
    if (!name || !/^[a-z0-9-]+$/.test(name)) return null;
    if (eqIdx >= 0) {
      let val = trimmed.slice(eqIdx + 1).trim();
      if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1);
      if (map.has(name) && map.get(name) !== val) return null;
      map.set(name, val);
    } else {
      if (map.has(name) && map.get(name) !== true) return null;
      map.set(name, true);
    }
  }
  return map;
}

/**
 * Evaluates original upstream response headers for RFC 9111 shared-cache eligibility.
 * R28: Computes corrected initialAgeSec using request/response timing, upstream Age, and Date.
 * Never rounds freshness upward or extends expired entries.
 */
export function evaluateResponseCacheability(
  statusCode: number,
  rawHeaders: Record<string, string | string[] | undefined>,
  routeTtlSec: number,
  bodyLength: number,
  nowMs = Date.now(),
  requestStartMs = nowMs,
  hasTrailers = false
): { cacheable: true; ttlSec: number; initialAgeSec: number; safeHeaders: Record<string, string> } | { cacheable: false; reason: string } {
  if (statusCode !== 200) return { cacheable: false, reason: 'status_not_200' };
  if (bodyLength > CACHE_MAX_BODY_BYTES) return { cacheable: false, reason: 'body_too_large' };
  if (hasTrailers || rawHeaders['trailer'] !== undefined) {
    return { cacheable: false, reason: 'response_has_trailers' };
  }

  if (rawHeaders['set-cookie'] !== undefined) return { cacheable: false, reason: 'set_cookie' };

  const contentEncoding = rawHeaders['content-encoding'];
  if (contentEncoding !== undefined) {
    const enc = (Array.isArray(contentEncoding) ? contentEncoding.join(',') : contentEncoding).trim().toLowerCase();
    if (enc !== '' && enc !== 'identity') {
      return { cacheable: false, reason: 'compressed_response' };
    }
  }

  const declaredCl = rawHeaders['content-length'];
  if (declaredCl !== undefined) {
    const clStr = Array.isArray(declaredCl) ? declaredCl[0] : declaredCl;
    if (clStr !== undefined && Number(clStr) !== bodyLength) {
      return { cacheable: false, reason: 'content_length_mismatch' };
    }
  }

  const hopByHop = new Set([
    'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'transfer-encoding', 'upgrade'
  ]);
  const connectionNominated = new Set<string>();
  const connRaw = rawHeaders['connection'];
  if (connRaw) {
    const s = Array.isArray(connRaw) ? connRaw.join(',') : connRaw;
    for (const tok of s.split(',')) {
      const n = tok.trim().toLowerCase();
      if (n) connectionNominated.add(n);
    }
  }

  const safeHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (hopByHop.has(lower) || connectionNominated.has(lower)) continue;
    if (!SAFE_RESPONSE_HEADERS.has(lower)) {
      return { cacheable: false, reason: `unsupported_response_header_${lower}` };
    }
    if (Array.isArray(v)) {
      if (v.length !== 1) return { cacheable: false, reason: `duplicate_response_header_${lower}` };
      safeHeaders[lower] = String(v[0]);
    } else {
      safeHeaders[lower] = String(v);
    }
  }

  const varyRaw = safeHeaders['vary'];
  if (varyRaw) {
    const varyTokens = varyRaw.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
    for (const tok of varyTokens) {
      if (tok === '*' || !ALLOWED_REP_HEADER_SET.has(tok)) {
        return { cacheable: false, reason: 'unsupported_vary' };
      }
    }
  }

  const ccRaw = safeHeaders['cache-control'];
  if (!ccRaw) return { cacheable: false, reason: 'missing_cache_control' };
  const directives = parseCacheControlDirectives(ccRaw);
  if (!directives) return { cacheable: false, reason: 'malformed_cache_control' };

  if (
    directives.has('no-store') ||
    directives.has('private') ||
    directives.has('no-cache') ||
    directives.has('must-revalidate') ||
    directives.has('proxy-revalidate') ||
    !directives.has('public')
  ) {
    return { cacheable: false, reason: 'non_public_directive' };
  }

  const sMaxAgeStr = directives.get('s-maxage');
  const maxAgeStr = directives.get('max-age');
  const rawMaxAge = typeof sMaxAgeStr === 'string' ? sMaxAgeStr : typeof maxAgeStr === 'string' ? maxAgeStr : null;
  if (rawMaxAge === null || !/^\d+$/.test(rawMaxAge)) {
    return { cacheable: false, reason: 'missing_positive_max_age' };
  }
  const freshnessLifetime = Number(rawMaxAge);
  if (!Number.isSafeInteger(freshnessLifetime) || freshnessLifetime <= 0) {
    return { cacheable: false, reason: 'non_positive_max_age' };
  }

  // RFC 9111 §4.2.3 conservative corrected initial age calculation (never rounds freshness upward).
  let upstreamAgeSec = 0;
  if (safeHeaders['age']) {
    if (!/^\d+$/.test(safeHeaders['age'].trim())) {
      return { cacheable: false, reason: 'malformed_age' };
    }
    upstreamAgeSec = Number(safeHeaders['age'].trim());
  }

  let apparentAgeSec = 0;
  if (safeHeaders['date']) {
    const dateMs = Date.parse(safeHeaders['date']);
    if (Number.isNaN(dateMs)) {
      return { cacheable: false, reason: 'malformed_date' };
    }
    if (nowMs > dateMs) {
      apparentAgeSec = Math.ceil((nowMs - dateMs) / 1000);
    }
  }

  const responseDelaySec = nowMs > requestStartMs ? Math.ceil((nowMs - requestStartMs) / 1000) : 0;
  const correctedAgeValueSec = upstreamAgeSec + responseDelaySec;
  const initialAgeSec = Math.max(apparentAgeSec, correctedAgeValueSec);

  const remainingFreshness = Math.floor(freshnessLifetime - initialAgeSec);
  if (remainingFreshness <= 0) {
    return { cacheable: false, reason: 'already_stale' };
  }

  const ttlSec = Math.min(remainingFreshness, Math.max(1, Math.min(CACHE_MAX_TTL_SEC, routeTtlSec)));
  safeHeaders['content-length'] = String(bodyLength);
  delete safeHeaders['age'];

  const headerSize = Buffer.byteLength(JSON.stringify(safeHeaders), 'utf8');
  if (headerSize > CACHE_MAX_HEADERS_BYTES) {
    return { cacheable: false, reason: 'headers_too_large' };
  }

  return { cacheable: true, ttlSec, initialAgeSec, safeHeaders };
}

const VALID_HEADER_NAME_REGEX = /^[a-z0-9-]+$/;
const INVALID_HEADER_VALUE_REGEX = /[\x00-\x1f\x7f]/;

/**
 * R34: Strictly validates a stored Redis cache entry BEFORE any response headers are applied.
 * Rejects future/invalid timestamps, expiration beyond route/global/upstream freshness,
 * invalid header names/values, missing/incompatible public Cache-Control, and bad Base64/length.
 */
function parseStoredEntry(
  raw: string,
  expectedDigest: string,
  routeTtlSec: number,
  nowMs: number
): InMemoryCacheResult | null {
  if (Buffer.byteLength(raw, 'utf8') > CACHE_MAX_ENCODED_BYTES) return null;
  let parsed: any;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  if (parsed.v !== 4 || parsed.digest !== expectedDigest || parsed.statusCode !== 200) return null;

  // Reject future, invalid, non-finite, or expired timestamps.
  if (
    typeof parsed.storedAtMs !== 'number' || !Number.isFinite(parsed.storedAtMs) ||
    parsed.storedAtMs <= 0 || parsed.storedAtMs > nowMs ||
    typeof parsed.expiresAtMs !== 'number' || !Number.isFinite(parsed.expiresAtMs) ||
    parsed.expiresAtMs <= parsed.storedAtMs || parsed.expiresAtMs <= nowMs
  ) {
    return null;
  }

  const maxAllowedTtlSec = Math.max(1, Math.min(CACHE_MAX_TTL_SEC, routeTtlSec));
  if (parsed.expiresAtMs - parsed.storedAtMs > maxAllowedTtlSec * 1000) {
    return null;
  }

  const initialAgeSec = typeof parsed.initialAgeSec === 'number' && Number.isInteger(parsed.initialAgeSec) && parsed.initialAgeSec >= 0
    ? parsed.initialAgeSec
    : -1;
  if (initialAgeSec < 0) return null;

  if (typeof parsed.bodyBase64 !== 'string') return null;
  if (parsed.bodyBase64.length % 4 !== 0 || !STRICT_BASE64_REGEX.test(parsed.bodyBase64)) return null;

  if (!parsed.headers || typeof parsed.headers !== 'object' || Array.isArray(parsed.headers)) return null;
  const headerJsonSize = Buffer.byteLength(JSON.stringify(parsed.headers), 'utf8');
  if (headerJsonSize > CACHE_MAX_HEADERS_BYTES) return null;

  const body = Buffer.from(parsed.bodyBase64, 'base64');
  if (body.length > CACHE_MAX_BODY_BYTES) return null;
  if (body.toString('base64') !== parsed.bodyBase64) return null;

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed.headers)) {
    const lower = k.toLowerCase();
    if (
      typeof v !== 'string' ||
      !VALID_HEADER_NAME_REGEX.test(lower) ||
      INVALID_HEADER_VALUE_REGEX.test(v) ||
      !SAFE_RESPONSE_HEADERS.has(lower)
    ) {
      return null;
    }
    // Use Node.js native header validation (rejects CRLF, invalid tokens, and non-Latin-1 chars).
    try {
      validateHeaderName(lower);
      validateHeaderValue(lower, v);
    } catch {
      return null;
    }
    headers[lower] = v;
  }

  if (headers['content-length'] !== undefined && Number(headers['content-length']) !== body.length) {
    return null;
  }

  // Require valid public Cache-Control directive and safe, finite upstream freshness.
  const ccRaw = headers['cache-control'];
  if (!ccRaw) return null;
  const directives = parseCacheControlDirectives(ccRaw);
  if (
    !directives ||
    !directives.has('public') ||
    directives.has('no-store') ||
    directives.has('private') ||
    directives.has('no-cache') ||
    directives.has('must-revalidate') ||
    directives.has('proxy-revalidate')
  ) {
    return null;
  }
  const sMaxAgeStr = directives.get('s-maxage');
  const maxAgeStr = directives.get('max-age');
  const rawMaxAge = typeof sMaxAgeStr === 'string' ? sMaxAgeStr : typeof maxAgeStr === 'string' ? maxAgeStr : null;
  if (rawMaxAge === null || !/^\d+$/.test(rawMaxAge)) return null;
  const parsedMaxAge = Number(rawMaxAge);
  if (!Number.isSafeInteger(parsedMaxAge) || parsedMaxAge <= 0) return null;
  const upstreamRemainingSec = Math.floor(parsedMaxAge - initialAgeSec);
  if (!Number.isFinite(upstreamRemainingSec) || upstreamRemainingSec <= 0) return null;
  if (parsed.expiresAtMs - parsed.storedAtMs > upstreamRemainingSec * 1000) return null;

  return {
    digest: expectedDigest,
    statusCode: 200,
    headers,
    body,
    initialAgeSec,
    storedAtMs: parsed.storedAtMs,
    expiresAtMs: parsed.expiresAtMs
  };
}

function sendCachedResponse(res: Response, req: Request, entry: InMemoryCacheResult): void {
  const requestId = getOrSetRequestId(req, res);
  const residentTimeSec = Math.max(0, Math.floor((Date.now() - entry.storedAtMs) / 1000));
  const ageSec = entry.initialAgeSec + residentTimeSec;

  for (const [k, v] of Object.entries(entry.headers)) {
    if (k === 'cache-control' || k === 'content-length' || k === 'age') continue;
    res.setHeader(k, v);
  }
  res.setHeader('Content-Length', String(entry.body.length));
  res.setHeader('Age', String(ageSec));
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Aegis-Cache', 'HIT');
  res.setHeader('X-Request-Id', requestId);
  res.setHeader('X-Shielded-By', 'AegisGate-Core');
  res.status(200).end(entry.body);
}

export interface CacheLeaderContext {
  slotKey: string;
  digest: string;
  routeTtlSec: number;
  requestStartMs: number;
  settle: (result: InMemoryCacheResult | null) => void;
}

export interface ResponseCacheOptions {
  dnsOptions?: SafeLookupOptions | undefined;
}

function isRequestDead(_req: Request, res: Response): boolean {
  // Note: in Node 22, req.destroyed becomes true once a request body stream finishes ('end').
  // Check response socket state (res.destroyed / res.writableEnded) for true client disconnect.
  return Boolean(res.destroyed || res.writableEnded);
}

export function createResponseCacheMiddleware(options?: ResponseCacheOptions) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const eligibility = evaluateCacheRequestEligibility(req);
    if (!eligibility.eligible) {
      res.setHeader('X-Aegis-Cache', 'BYPASS');
      return next();
    }

    if (activeCacheAttempts >= MAX_CACHE_ATTEMPTS) {
      res.setHeader('X-Aegis-Cache', 'BYPASS');
      return next();
    }

    activeCacheAttempts += 1;
    let attemptReleased = false;
    const releaseAttempt = () => {
      if (!attemptReleased) {
        attemptReleased = true;
        activeCacheAttempts = Math.max(0, activeCacheAttempts - 1);
      }
    };

    try {
      const targetUrl = String((req as any).targetUrl || '');
      const dnsCheck = await validateTargetUrlWithDns(targetUrl, options?.dnsOptions);
      // R29: Check request liveness after every async operation.
      if (isRequestDead(req, res)) {
        releaseAttempt();
        return;
      }
      if (!dnsCheck.valid) {
        releaseAttempt();
        res.setHeader('X-Aegis-Cache', 'BYPASS');
        sendGatewayError(res, 503, 'upstream_unavailable', req);
        return;
      }

      // Check shared Redis fixed slot.
      try {
        const cachedRaw = await redisClient.get(eligibility.slotKey);
        if (isRequestDead(req, res)) {
          releaseAttempt();
          return;
        }
        if (cachedRaw) {
          const parsed = parseStoredEntry(cachedRaw, eligibility.digest, eligibility.route.ttlSec, Date.now());
          if (parsed) {
            try {
              sendCachedResponse(res, req, parsed);
            } finally {
              releaseAttempt();
            }
            return;
          }
        }
      } catch {
        releaseAttempt();
        if (isRequestDead(req, res)) {
          return;
        }
        res.setHeader('X-Aegis-Cache', 'BYPASS');
        return next();
      }

      if (isRequestDead(req, res)) {
        releaseAttempt();
        return;
      }

      // Single-flight check (same-tick synchronous map check).
      const existingFlight = inFlightFetches.get(eligibility.digest);
      if (existingFlight) {
        // R32: If the leader already completed and is only finishing its async Redis write,
        // replay/check immediately without creating a duplicate upstream request or waiter.
        if (existingFlight.settled) {
          const result = existingFlight.completedResult;
          if (result && result.expiresAtMs > Date.now()) {
            const followerDns = await validateTargetUrlWithDns(targetUrl, options?.dnsOptions);
            if (isRequestDead(req, res)) {
              releaseAttempt();
              return;
            }
            if (!followerDns.valid) {
              releaseAttempt();
              res.setHeader('X-Aegis-Cache', 'BYPASS');
              sendGatewayError(res, 503, 'upstream_unavailable', req);
              return;
            }
            if (result.expiresAtMs > Date.now()) {
              try {
                sendCachedResponse(res, req, result);
              } finally {
                releaseAttempt();
              }
              return;
            }
          }
          releaseAttempt();
          if (isRequestDead(req, res)) return;
          res.setHeader('X-Aegis-Cache', 'BYPASS');
          return next();
        }

        if (
          existingFlight.subscribers.size >= MAX_WAITERS_PER_KEY ||
          activeTotalWaiters >= MAX_TOTAL_WAITERS
        ) {
          releaseAttempt();
          res.setHeader('X-Aegis-Cache', 'BYPASS');
          return next();
        }

        // R32: Detachable per-follower subscription so disconnected clients are removed immediately.
        activeTotalWaiters += 1;
        let waiterDone = false;

        const onClientClose = () => {
          if (waiterDone) return;
          waiterDone = true;
          existingFlight.subscribers.delete(onFlightSettled);
          activeTotalWaiters = Math.max(0, activeTotalWaiters - 1);
          releaseAttempt();
        };

        const onFlightSettled = (result: InMemoryCacheResult | null) => {
          if (waiterDone) return;
          waiterDone = true;
          res.off('close', onClientClose);
          existingFlight.subscribers.delete(onFlightSettled);
          activeTotalWaiters = Math.max(0, activeTotalWaiters - 1);

          void (async () => {
            try {
              if (isRequestDead(req, res)) {
                return;
              }
              if (result && result.expiresAtMs > Date.now()) {
                // Keep activeCacheAttempts held throughout follower DNS revalidation and replay!
                const followerDns = await validateTargetUrlWithDns(targetUrl, options?.dnsOptions);
                if (isRequestDead(req, res)) {
                  return;
                }
                if (!followerDns.valid) {
                  res.setHeader('X-Aegis-Cache', 'BYPASS');
                  sendGatewayError(res, 503, 'upstream_unavailable', req);
                  return;
                }
                if (result.expiresAtMs > Date.now()) {
                  sendCachedResponse(res, req, result);
                  return;
                }
              }
              if (isRequestDead(req, res)) return;
              res.setHeader('X-Aegis-Cache', 'BYPASS');
              next();
            } catch {
              if (!isRequestDead(req, res)) {
                res.setHeader('X-Aegis-Cache', 'BYPASS');
                next();
              }
            } finally {
              releaseAttempt();
            }
          })();
        };

        existingFlight.subscribers.add(onFlightSettled);
        res.once('close', onClientClose);
        return;
      }

      if (inFlightFetches.size >= MAX_CACHE_FLIGHTS) {
        releaseAttempt();
        res.setHeader('X-Aegis-Cache', 'BYPASS');
        return next();
      }

      const token = Symbol('flight');

      const cleanupFlight = () => {
        const current = inFlightFetches.get(eligibility.digest);
        if (current && current.token === token) {
          inFlightFetches.delete(eligibility.digest);
        }
      };

      const settle = (result: InMemoryCacheResult | null) => {
        if (flight.settled) return;
        flight.settled = true;
        flight.completedResult = result;
        clearTimeout(flight.timer);

        // Notify all currently connected subscribers and clear the set immediately.
        const subs = [...flight.subscribers];
        flight.subscribers.clear();
        for (const cb of subs) {
          cb(result);
        }

        if (result && activePendingWrites < MAX_PENDING_REDIS_WRITES) {
          const stored: StoredCacheEntry = {
            v: 4,
            digest: result.digest,
            statusCode: 200,
            headers: result.headers,
            bodyBase64: result.body.toString('base64'),
            initialAgeSec: result.initialAgeSec,
            storedAtMs: result.storedAtMs,
            expiresAtMs: result.expiresAtMs
          };
          const encoded = JSON.stringify(stored);
          if (Buffer.byteLength(encoded, 'utf8') <= CACHE_MAX_ENCODED_BYTES) {
            const ttlSec = Math.floor((result.expiresAtMs - Date.now()) / 1000);
            if (ttlSec >= 1) {
              const cappedTtl = Math.min(CACHE_MAX_TTL_SEC, ttlSec);
              activePendingWrites += 1;
              redisClient.setex(eligibility.slotKey, cappedTtl, encoded)
                .catch(() => {
                  // Fail open on Redis write error.
                })
                .finally(() => {
                  activePendingWrites = Math.max(0, activePendingWrites - 1);
                  cleanupFlight();
                  releaseAttempt();
                });
              return;
            }
          }
        }

        cleanupFlight();
        releaseAttempt();
      };

      const timer = setTimeout(() => {
        settle(null);
      }, CACHE_WAITER_TIMEOUT_MS);
      timer.unref?.();

      const flight: FlightEntry = {
        digest: eligibility.digest,
        token,
        subscribers: new Set(),
        completedResult: null,
        settled: false,
        timer
      };
      inFlightFetches.set(eligibility.digest, flight);

      const leaderCtx: CacheLeaderContext = {
        slotKey: eligibility.slotKey,
        digest: eligibility.digest,
        routeTtlSec: eligibility.route.ttlSec,
        requestStartMs: Date.now(),
        settle
      };
      (req as any).cacheLeader = leaderCtx;
      res.setHeader('X-Aegis-Cache', 'MISS');
      res.once('close', () => {
        if (!flight.settled) {
          settle(null);
        }
      });

      next();
    } catch {
      releaseAttempt();
      if (isRequestDead(req, res)) return;
      res.setHeader('X-Aegis-Cache', 'BYPASS');
      next();
    }
  };
}
