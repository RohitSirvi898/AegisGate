import crypto from 'node:crypto';
import type { Request } from 'express';

// Accepts new 32-byte keys (64 lowercase hex) and legacy migrated 24-byte keys (48 lowercase hex).
export const API_KEY_PREFIX = 'ag_live_';
export const API_KEY_REGEX = /^ag_live_(?:[0-9a-f]{48}|[0-9a-f]{64})$/;
export const MAX_API_KEY_LENGTH = API_KEY_PREFIX.length + 64;

export interface GeneratedApiKey {
  rawKey: string;
  keyHash: string;
  keyPrefix: string;
  keyLast4: string;
}

export function generateApiKey(): GeneratedApiKey {
  const randomHex = crypto.randomBytes(32).toString('hex');
  const rawKey = `${API_KEY_PREFIX}${randomHex}`;
  return {
    rawKey,
    keyHash: hashApiKey(rawKey),
    keyPrefix: rawKey.slice(0, API_KEY_PREFIX.length + 4),
    keyLast4: randomHex.slice(-4)
  };
}

export function isValidApiKeyFormat(raw: unknown): raw is string {
  return typeof raw === 'string' && raw.length <= MAX_API_KEY_LENGTH && API_KEY_REGEX.test(raw);
}

export function hashApiKey(rawKey: string): string {
  return crypto.createHash('sha256').update(rawKey, 'utf8').digest('hex');
}

export function formatMaskedKeyId(prefix?: string | null, last4?: string | null): string {
  if (!prefix && !last4) return 'none';
  return `${prefix || API_KEY_PREFIX}...${last4 || '****'}`;
}

export type ExtractApiKeyResult =
  | { ok: true; rawKey: string; keyHash: string }
  | { ok: false; reason: 'missing' | 'duplicate' | 'conflict' | 'malformed' };

/**
 * Strictly extracts a single gateway API key from X-Aegis-Api-Key or legacy X-Api-Key.
 * Uses req.rawHeaders to detect duplicate header occurrences, conflicting aliases,
 * comma-joined values, and non-canonical whitespace. Case-sensitive value check.
 */
export function extractSingleApiKey(req: Pick<Request, 'rawHeaders' | 'headers'>): ExtractApiKeyResult {
  const found: Array<{ name: string; value: string }> = [];

  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      const name = (req.rawHeaders[i] || '').toLowerCase();
      if (name === 'x-aegis-api-key' || name === 'x-api-key') {
        found.push({ name, value: req.rawHeaders[i + 1] ?? '' });
      }
    }
  } else {
    // Fallback for synthetic unit-test request objects lacking rawHeaders
    for (const name of ['x-aegis-api-key', 'x-api-key'] as const) {
      const val = req.headers?.[name];
      if (val === undefined) continue;
      if (Array.isArray(val)) {
        for (const item of val) {
          found.push({ name, value: String(item) });
        }
      } else {
        found.push({ name, value: String(val) });
      }
    }
  }

  if (found.length === 0) {
    return { ok: false, reason: 'missing' };
  }

  if (found.length > 1) {
    const distinctNames = new Set(found.map((f) => f.name));
    return { ok: false, reason: distinctNames.size > 1 ? 'conflict' : 'duplicate' };
  }

  const rawValue = found[0]!.value;
  if (!isValidApiKeyFormat(rawValue)) {
    return { ok: false, reason: 'malformed' };
  }

  return {
    ok: true,
    rawKey: rawValue,
    keyHash: hashApiKey(rawValue)
  };
}

/**
 * Bounded process-local negative cache for confirmed unknown API-key SHA-256 digests only.
 * Never stores positive authorizations, raw keys, or backend failure states.
 */
export class NegativeKeyCache {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(maxEntries = 4096, ttlMs = 5000) {
    this.maxEntries = maxEntries;
    this.ttlMs = ttlMs;
  }

  private pruneExpired(now: number): void {
    for (const [digest, expiresAt] of this.entries) {
      if (expiresAt <= now) {
        this.entries.delete(digest);
      }
    }
  }

  has(digest: string): boolean {
    const now = Date.now();
    const expiresAt = this.entries.get(digest);
    if (expiresAt === undefined) return false;
    if (expiresAt <= now) {
      this.entries.delete(digest);
      return false;
    }
    return true;
  }

  add(digest: string): void {
    const now = Date.now();
    if (this.entries.size >= this.maxEntries) {
      this.pruneExpired(now);
    }
    if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(digest, now + this.ttlMs);
  }

  delete(digest: string): void {
    this.entries.delete(digest);
  }

  clear(): void {
    this.entries.clear();
  }

  size(): number {
    return this.entries.size;
  }
}

export const negativeKeyCache = new NegativeKeyCache(4096, 5000);
