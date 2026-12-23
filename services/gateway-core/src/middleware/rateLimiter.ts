import type { NextFunction, Request, Response } from 'express';

import { redisClient } from '../config/redis.js';
import { sendGatewayError } from '../utils/errors.js';
import { getClientIp } from '../utils/ip.js';
import { isAuthPath, isControlPlanePath, isTelemetryIngestPath } from '../utils/routes.js';
import { recordAbuseEvent } from './ipJail.js';

const WINDOW_SIZE_IN_SECONDS = 60;
const MAX_ENV_RATE_LIMIT = 1_000_000;
export const MAX_LOCAL_FALLBACK_ENTRIES = 10_000;

export function parsePositiveIntEnv(name: string, fallback: number, max = MAX_ENV_RATE_LIMIT): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`FATAL: Environment variable ${name} must be a positive finite integer.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0 || parsed > max) {
    throw new Error(`FATAL: Environment variable ${name} must be between 1 and ${max}.`);
  }
  return parsed;
}

const PREAUTH_DATA_MAX_REQUEST_LIMIT = parsePositiveIntEnv('PREAUTH_DATA_RATE_LIMIT', 120);
const DATA_PLANE_MAX_REQUEST_LIMIT = parsePositiveIntEnv('DATA_PLANE_RATE_LIMIT', 20);
const CONTROL_PLANE_MAX_REQUEST_LIMIT = parsePositiveIntEnv('CONTROL_PLANE_RATE_LIMIT', 120);
const CONTROL_AUTH_MAX_REQUEST_LIMIT = parsePositiveIntEnv('CONTROL_AUTH_RATE_LIMIT', 30);
const TELEMETRY_INGEST_MAX_REQUEST_LIMIT = parsePositiveIntEnv('TELEMETRY_INGEST_RATE_LIMIT', 120);
const TELEMETRY_TENANT_MAX_REQUEST_LIMIT = parsePositiveIntEnv('TELEMETRY_TENANT_RATE_LIMIT', 60);

interface LocalCounter {
  count: number;
  expiresAt: number;
}

const localFallbackCounters = new Map<string, LocalCounter>();

/**
 * Bounded per-process fixed-window fallback counter used only when Redis is unavailable
 * for non-fail-closed buckets (data plane & control plane).
 *
 * R17 guarantees:
 *  - Only EXPIRED entries are ever pruned.
 *  - Existing active counters are retained and continue enforcing their limits.
 *  - When all slots are occupied by active entries, new identities are rejected rather
 *    than evicting unexpired counters.
 */
export function incrementLocalFallback(
  key: string,
  limit: number,
  nowMs: number,
  windowEndMs: number,
  maxEntries = MAX_LOCAL_FALLBACK_ENTRIES
): { allowed: boolean; count: number; retryAfterSeconds: number; capacityExceeded: boolean } {
  const retryAfterSeconds = Math.max(1, Math.ceil((windowEndMs - nowMs) / 1000));

  const existing = localFallbackCounters.get(key);
  if (existing && existing.expiresAt > nowMs) {
    existing.count += 1;
    return {
      allowed: existing.count <= limit,
      count: existing.count,
      retryAfterSeconds: Math.max(1, Math.ceil((existing.expiresAt - nowMs) / 1000)),
      capacityExceeded: false
    };
  }

  // Existing entry is absent or expired: prune expired entries if at capacity.
  if (existing && existing.expiresAt <= nowMs) {
    localFallbackCounters.delete(key);
  }

  if (localFallbackCounters.size >= maxEntries) {
    for (const [k, v] of localFallbackCounters) {
      if (v.expiresAt <= nowMs) {
        localFallbackCounters.delete(k);
      }
    }
  }

  if (localFallbackCounters.size >= maxEntries) {
    return {
      allowed: false,
      count: limit + 1,
      retryAfterSeconds,
      capacityExceeded: true
    };
  }

  localFallbackCounters.set(key, { count: 1, expiresAt: windowEndMs });
  return {
    allowed: 1 <= limit,
    count: 1,
    retryAfterSeconds,
    capacityExceeded: false
  };
}

export function clearLocalFallbackCountersForTest(): void {
  localFallbackCounters.clear();
}

export function getLocalFallbackSizeForTest(): number {
  return localFallbackCounters.size;
}

export interface RatePolicy {
  bucket: 'auth' | 'telemetry_ingest' | 'control' | 'data';
  limit: number;
  failClosedOnRedisError: boolean;
}

export function selectRatePolicy(req: Pick<Request, 'method' | 'path' | 'originalUrl'>): RatePolicy {
  const targetPath = req.path || req.originalUrl || '';

  if (isAuthPath(targetPath)) {
    return {
      bucket: 'auth',
      limit: CONTROL_AUTH_MAX_REQUEST_LIMIT,
      failClosedOnRedisError: true
    };
  }

  if (req.method.toUpperCase() === 'POST' && isTelemetryIngestPath(targetPath)) {
    return {
      bucket: 'telemetry_ingest',
      limit: TELEMETRY_INGEST_MAX_REQUEST_LIMIT,
      failClosedOnRedisError: true
    };
  }

  if (isControlPlanePath(targetPath)) {
    return {
      bucket: 'control',
      limit: CONTROL_PLANE_MAX_REQUEST_LIMIT,
      failClosedOnRedisError: false
    };
  }

  return {
    bucket: 'data',
    limit: PREAUTH_DATA_MAX_REQUEST_LIMIT,
    failClosedOnRedisError: false
  };
}

function parseRateLimitResult(
  raw: unknown,
  remainingWindowSeconds: number
): { allowed: boolean; count: number; retryAfterSeconds: number } {
  const safeRemaining = Math.max(1, Math.ceil(remainingWindowSeconds));
  if (Array.isArray(raw)) {
    const allowed = Number(raw[0]) === 1;
    const count = Number(raw[1]) || 0;
    const ttl = Number(raw[2]);
    // R21: Retry-After reflects the remaining aligned fixed window.
    const retryAfterSeconds = Number.isFinite(ttl) && ttl > 0
      ? Math.max(1, Math.min(safeRemaining, Math.ceil(ttl)))
      : safeRemaining;
    return { allowed, count, retryAfterSeconds };
  }
  const allowed = raw === 1;
  return {
    allowed,
    count: allowed ? 1 : 0,
    retryAfterSeconds: safeRemaining
  };
}

async function applyWindowLimit(
  req: Request,
  res: Response,
  next: NextFunction,
  redisKey: string,
  limit: number,
  bucketName: string,
  failClosedOnRedisError: boolean,
  scoreAbuseOnFirstOverLimit: boolean
): Promise<void> {
  const clientIp = (req as any).clientIp || getClientIp(req);
  (req as any).clientIp = clientIp;

  const nowMs = Date.now();
  const windowMs = WINDOW_SIZE_IN_SECONDS * 1000;
  const currentWindow = Math.floor(nowMs / windowMs);
  const windowEndMs = (currentWindow + 1) * windowMs;
  const remainingSeconds = Math.max(1, Math.ceil((windowEndMs - nowMs) / 1000));

  try {
    const raw = await redisClient.rateLimitIncr(
      redisKey,
      WINDOW_SIZE_IN_SECONDS,
      limit
    );
    const { allowed, count, retryAfterSeconds } = parseRateLimitResult(raw, remainingSeconds);

    if (allowed) {
      next();
      return;
    }

    if (scoreAbuseOnFirstOverLimit && count === limit + 1) {
      recordAbuseEvent(clientIp, 1).catch((err) => {
        console.error('[Rate Limit Abuse Scoring Error]:', err?.message || err);
      });
    }

    sendGatewayError(res, 429, 'rate_limited', req, {
      retryAfterSeconds
    });
  } catch (error: any) {
    if (failClosedOnRedisError) {
      console.error(`[Rate Limiter Fail-Closed] Redis unavailable for ${bucketName}:`, error?.name || 'Error');
      sendGatewayError(res, 503, 'auth_backend_unavailable', req);
      return;
    }

    console.error(`[Rate Limiter Degraded Local Fallback] Redis unavailable for ${bucketName}:`, error?.name || 'Error');
    res.setHeader('X-Aegis-Limiter-Degraded', 'true');
    const localResult = incrementLocalFallback(redisKey, limit, nowMs, windowEndMs);
    if (localResult.allowed) {
      next();
      return;
    }
    sendGatewayError(res, 429, 'rate_limited', req, {
      retryAfterSeconds: localResult.retryAfterSeconds
    });
  }
}

export const rateLimiter = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const clientIp = (req as any).clientIp || getClientIp(req);
  (req as any).clientIp = clientIp;

  const policy = selectRatePolicy(req);
  const currentWindow = Math.floor(Date.now() / (WINDOW_SIZE_IN_SECONDS * 1000));
  const redisKey = policy.bucket === 'data'
    ? `rate_limit:${clientIp}:${currentWindow}`
    : `rate_limit:${policy.bucket}:${clientIp}:${currentWindow}`;

  await applyWindowLimit(
    req,
    res,
    next,
    redisKey,
    policy.limit,
    policy.bucket,
    policy.failClosedOnRedisError,
    policy.bucket === 'data'
  );
};

/**
 * Second-tier rate limiter applied AFTER resolveProjectMiddleware on the data plane.
 * Enforces the tighter per-(projectId, clientIp) quota using the authoritative MongoDB projectId.
 */
export const tenantRateLimiter = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const projectId = (req as any).projectId;
  if (!projectId || typeof projectId !== 'string') {
    next();
    return;
  }

  const clientIp = (req as any).clientIp || getClientIp(req);
  (req as any).clientIp = clientIp;
  const currentWindow = Math.floor(Date.now() / (WINDOW_SIZE_IN_SECONDS * 1000));
  const redisKey = `rate_limit:project:${projectId}:${clientIp}:${currentWindow}`;

  await applyWindowLimit(
    req,
    res,
    next,
    redisKey,
    DATA_PLANE_MAX_REQUEST_LIMIT,
    'data_tenant',
    false,
    true
  );
};

/**
 * R18: Separate per-(projectId, clientIp) quota for POST /api/v1/analytics/telemetry
 * applied AFTER resolveProjectMiddleware (fail-closed 503 on Redis outage).
 */
export const telemetryTenantRateLimiter = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const projectId = (req as any).projectId;
  if (!projectId || typeof projectId !== 'string') {
    sendGatewayError(res, 401, 'invalid_or_missing_credentials', req);
    return;
  }

  const clientIp = (req as any).clientIp || getClientIp(req);
  (req as any).clientIp = clientIp;
  const currentWindow = Math.floor(Date.now() / (WINDOW_SIZE_IN_SECONDS * 1000));
  const redisKey = `rate_limit:telemetry_project:${projectId}:${clientIp}:${currentWindow}`;

  await applyWindowLimit(
    req,
    res,
    next,
    redisKey,
    TELEMETRY_TENANT_MAX_REQUEST_LIMIT,
    'telemetry_project',
    true,
    false
  );
};
