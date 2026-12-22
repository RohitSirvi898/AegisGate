import type { NextFunction, Request, Response } from 'express';

import { redisClient } from '../config/redis.js';
import { sendGatewayError } from '../utils/errors.js';
import { getClientIp } from '../utils/ip.js';
import { isAuthPath, isControlPlanePath, isTelemetryIngestPath } from '../utils/routes.js';

const WINDOW_SIZE_IN_SECONDS = 60;
const DATA_PLANE_MAX_REQUEST_LIMIT = 20;

export function parsePositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }
  const parsed = Number(raw.trim());
  if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed <= 0) {
    throw new Error(`FATAL: Environment variable ${name} must be a positive finite integer.`);
  }
  return parsed;
}

const CONTROL_PLANE_MAX_REQUEST_LIMIT = parsePositiveIntEnv('CONTROL_PLANE_RATE_LIMIT', 120);
const CONTROL_AUTH_MAX_REQUEST_LIMIT = parsePositiveIntEnv('CONTROL_AUTH_RATE_LIMIT', 30);
const TELEMETRY_INGEST_MAX_REQUEST_LIMIT = parsePositiveIntEnv('TELEMETRY_INGEST_RATE_LIMIT', 120);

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
    limit: DATA_PLANE_MAX_REQUEST_LIMIT,
    failClosedOnRedisError: false
  };
}

export const rateLimiter = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const clientIp = (req as any).clientIp || getClientIp(req);
  (req as any).clientIp = clientIp;

  const policy = selectRatePolicy(req);
  const currentWindow = Math.floor(Date.now() / (WINDOW_SIZE_IN_SECONDS * 1000));
  const redisKey = policy.bucket === 'data'
    ? `rate_limit:${clientIp}:${currentWindow}`
    : `rate_limit:${policy.bucket}:${clientIp}:${currentWindow}`;

  try {
    const result = await redisClient.rateLimitIncr(
      redisKey,
      WINDOW_SIZE_IN_SECONDS,
      policy.limit
    );

    if (result === 1) {
      next();
    } else {
      sendGatewayError(res, 429, 'rate_limited', req, {
        retryAfterSeconds: WINDOW_SIZE_IN_SECONDS
      });
    }
  } catch (error: any) {
    if (policy.failClosedOnRedisError) {
      console.error(`[Rate Limiter Fail-Closed] Redis unavailable for ${policy.bucket}:`, error?.message || error);
      sendGatewayError(res, 503, 'auth_backend_unavailable', req);
      return;
    }
    console.error(`[Rate Limiter Fault Check] Degrading rate limiter layer gracefully:`, error?.message || error);
    res.setHeader('X-Aegis-Limiter-Degraded', 'true');
    next();
  }
};
