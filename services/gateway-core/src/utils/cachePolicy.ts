import crypto from 'node:crypto';

import { isReservedNamespacePath } from './routes.js';

export interface PublicCacheRoute {
  path: string;
  ttlSec: number;
  allowedQueryParams: string[];
}

export const MAX_PUBLIC_CACHE_ROUTES = 20;
export const MAX_CACHE_PATH_BYTES = 256;
export const MAX_ALLOWED_QUERY_PARAMS = 10;
export const MAX_QUERY_PARAM_LENGTH = 64;
export const MIN_CACHE_TTL_SEC = 1;
export const MAX_CACHE_TTL_SEC = 60;

const ALLOWED_ROUTE_KEYS = new Set(['path', 'ttlSec', 'allowedQueryParams']);
const QUERY_PARAM_NAME_REGEX = /^[A-Za-z0-9._-]{1,64}$/;
const CACHE_REVISION_REGEX = /^[0-9a-f]{32}$/;

export function generateCacheRevision(): string {
  return crypto.randomBytes(16).toString('hex');
}

export function isValidCacheRevision(value: unknown): value is string {
  return typeof value === 'string' && CACHE_REVISION_REGEX.test(value);
}

export function isValidCachePath(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  if (!raw.startsWith('/')) return false;
  if (Buffer.byteLength(raw, 'utf8') > MAX_CACHE_PATH_BYTES) return false;
  if (/[\x00-\x1f\x7f\s\\?%#*]/.test(raw)) return false;
  // Disallow repeated slashes (e.g. "//", "/a//b"). Root "/" is explicitly allowed.
  if (raw.includes('//')) return false;
  // Disallow dot segments ("/.", "/..", "/a/./b", "/a/../b").
  const segments = raw.split('/');
  for (const seg of segments) {
    if (seg === '.' || seg === '..') return false;
  }
  // Never allow caching reserved control-plane / demo namespaces.
  if (isReservedNamespacePath(raw)) return false;
  return true;
}

export type CachePolicyValidationResult =
  | { valid: true; routes: PublicCacheRoute[] }
  | { valid: false; reason: string };

/**
 * Validates owner-configured `publicCacheRoutes` for POST/PUT /api/v1/projects.
 * Strictly rejects unknown fields, operator objects, duplicates, ambiguous paths,
 * wildcards, reserved namespaces, invalid TTLs, and non-empty policies without targetUrl.
 */
export function validatePublicCacheRoutes(
  raw: unknown,
  effectiveTargetUrl: string
): CachePolicyValidationResult {
  if (raw === undefined) {
    return { valid: true, routes: [] };
  }
  if (!Array.isArray(raw)) {
    return { valid: false, reason: 'publicCacheRoutes must be an array.' };
  }
  if (raw.length > MAX_PUBLIC_CACHE_ROUTES) {
    return {
      valid: false,
      reason: `publicCacheRoutes must contain at most ${MAX_PUBLIC_CACHE_ROUTES} entries.`
    };
  }
  if (raw.length > 0 && (!effectiveTargetUrl || effectiveTargetUrl.trim() === '')) {
    return {
      valid: false,
      reason: 'A valid upstream targetUrl is required when publicCacheRoutes is non-empty.'
    };
  }

  const seenPaths = new Set<string>();
  const normalized: PublicCacheRoute[] = [];

  for (const entry of raw) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      return { valid: false, reason: 'Each publicCacheRoutes entry must be a plain object.' };
    }
    const keys = Object.keys(entry);
    for (const k of keys) {
      if (!ALLOWED_ROUTE_KEYS.has(k)) {
        return { valid: false, reason: `Unknown field '${k}' in publicCacheRoutes entry.` };
      }
    }

    const { path: routePath, ttlSec, allowedQueryParams } = entry as Record<string, unknown>;
    if (!isValidCachePath(routePath)) {
      return {
        valid: false,
        reason: 'Each publicCacheRoutes path must be an exact, unambiguous local path (max 256 bytes, no wildcards/query/encodes/reserved prefixes).'
      };
    }
    if (seenPaths.has(routePath)) {
      return { valid: false, reason: `Duplicate publicCacheRoutes path '${routePath}'.` };
    }
    seenPaths.add(routePath);

    if (
      typeof ttlSec !== 'number' ||
      !Number.isSafeInteger(ttlSec) ||
      ttlSec < MIN_CACHE_TTL_SEC ||
      ttlSec > MAX_CACHE_TTL_SEC
    ) {
      return {
        valid: false,
        reason: `publicCacheRoutes ttlSec must be an integer between ${MIN_CACHE_TTL_SEC} and ${MAX_CACHE_TTL_SEC}.`
      };
    }

    if (!Array.isArray(allowedQueryParams)) {
      return { valid: false, reason: 'publicCacheRoutes allowedQueryParams must be an array.' };
    }
    if (allowedQueryParams.length > MAX_ALLOWED_QUERY_PARAMS) {
      return {
        valid: false,
        reason: `publicCacheRoutes allowedQueryParams must contain at most ${MAX_ALLOWED_QUERY_PARAMS} entries.`
      };
    }

    const seenParams = new Set<string>();
    const cleanParams: string[] = [];
    for (const p of allowedQueryParams) {
      if (typeof p !== 'string' || p.length > MAX_QUERY_PARAM_LENGTH || !QUERY_PARAM_NAME_REGEX.test(p)) {
        return {
          valid: false,
          reason: 'Each allowedQueryParams name must be a simple ASCII token (1-64 chars).'
        };
      }
      if (seenParams.has(p)) {
        return { valid: false, reason: `Duplicate allowedQueryParams name '${p}'.` };
      }
      seenParams.add(p);
      cleanParams.push(p);
    }

    normalized.push({
      path: routePath,
      ttlSec,
      allowedQueryParams: cleanParams
    });
  }

  return { valid: true, routes: normalized };
}

function unwrapPlainEntry(entry: unknown): unknown {
  if (entry && typeof entry === 'object' && typeof (entry as any).toObject === 'function') {
    return (entry as any).toObject();
  }
  return entry;
}

/**
 * Safely parses persisted cache policy from a MongoDB project document.
 * Returns null if missing, empty, or malformed (fail-closed: cache disabled).
 */
export function parsePersistedCachePolicy(
  rawRoutes: unknown,
  rawRevision: unknown
): { routes: PublicCacheRoute[]; revision: string } | null {
  if (!isValidCacheRevision(rawRevision)) return null;
  if (!Array.isArray(rawRoutes) || rawRoutes.length === 0) return null;
  const plain = rawRoutes.map(unwrapPlainEntry);
  const check = validatePublicCacheRoutes(plain, 'https://placeholder.invalid');
  if (!check.valid || check.routes.length === 0) return null;
  return { routes: check.routes, revision: rawRevision };
}

export function copyPublicCacheRoutes(raw: unknown): PublicCacheRoute[] {
  if (!Array.isArray(raw) || raw.length === 0) return [];
  const plain = raw.map(unwrapPlainEntry);
  const check = validatePublicCacheRoutes(plain, 'https://placeholder.invalid');
  if (!check.valid) return [];
  return check.routes;
}
