import net from 'node:net';

import type { NextFunction, Request, Response } from 'express';

import { redisClient } from '../config/redis.js';
import { sendGatewayError } from '../utils/errors.js';
import { cleanIpString, getClientIp, normalizeClientIp, truncateIpv6To64 } from '../utils/ip.js';
import { isAdminPath } from '../utils/routes.js';

function parseBoundedPositiveIntEnv(name: string, fallback: number, max: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`FATAL: Environment variable ${name} must be a positive integer.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0 || parsed > max) {
    throw new Error(`FATAL: Environment variable ${name} must be between 1 and ${max}.`);
  }
  return parsed;
}

const ABUSE_THRESHOLD = parseBoundedPositiveIntEnv('ABUSE_THRESHOLD', 3, 1000);
const ABUSE_WINDOW_SECONDS = parseBoundedPositiveIntEnv('ABUSE_WINDOW_SECONDS', 60, 86400);
const JAIL_TTL_SECONDS = parseBoundedPositiveIntEnv('JAIL_TTL_SECONDS', 600, 604800);

export const MAX_JAIL_SCAN_KEYS = 500;
export const MAX_JAIL_SCAN_ITERATIONS = 50;

export type JailIpValidationResult =
  | { valid: true; normalized: string }
  | { valid: false; reason: string };

/**
 * Validates and normalizes an IPv4, IPv6, or IPv6 /64 jail identity.
 */
export function validateJailIpIdentity(rawIp: unknown): JailIpValidationResult {
  if (typeof rawIp !== 'string') {
    return { valid: false, reason: 'IP identity must be a non-empty string.' };
  }

  const trimmed = rawIp.trim();
  if (!trimmed || /\s/.test(trimmed)) {
    return { valid: false, reason: 'IP identity must not be empty or contain whitespace.' };
  }

  if (trimmed.includes('/')) {
    const parts = trimmed.split('/');
    if (parts.length !== 2 || parts[1] !== '64') {
      return { valid: false, reason: 'Only IPv6 /64 CIDR prefixes are valid jail identities.' };
    }
    const addr = cleanIpString(parts[0] || '');
    if (!net.isIPv6(addr)) {
      return { valid: false, reason: 'Prefix /64 is only valid for IPv6 addresses.' };
    }
    return { valid: true, normalized: truncateIpv6To64(addr) };
  }

  const cleaned = cleanIpString(trimmed);
  if (net.isIPv4(cleaned)) {
    return { valid: true, normalized: cleaned };
  }
  if (net.isIPv6(cleaned)) {
    return { valid: true, normalized: truncateIpv6To64(cleaned) };
  }

  return { valid: false, reason: 'Invalid IPv4, IPv6, or IPv6 /64 address format.' };
}

// Atomic Lua script: increments abuse points, sets expiration, and jails IP upon reaching threshold
const RECORD_ABUSE_LUA = `
local abuseKey = KEYS[1]
local jailKey = KEYS[2]
local points = tonumber(ARGV[1]) or 1
local threshold = tonumber(ARGV[2]) or 3
local abuseTtl = tonumber(ARGV[3]) or 60
local jailTtl = tonumber(ARGV[4]) or 600

local current = redis.call("INCRBY", abuseKey, points)
local ttl = redis.call("TTL", abuseKey)
if ttl == -1 then
    redis.call("EXPIRE", abuseKey, abuseTtl)
end

if current >= threshold then
    redis.call("SETEX", jailKey, jailTtl, "banned")
    return { current, 1 }
else
    return { current, 0 }
end
`;

export async function recordAbuseEvent(
  clientIp: string,
  points: number = 1
): Promise<{ score: number; jailed: boolean }> {
  const cleanIp = normalizeClientIp(clientIp);

  try {
    const result = (await redisClient.eval(
      RECORD_ABUSE_LUA,
      2,
      `abuse:${cleanIp}`,
      `jail:${cleanIp}`,
      points.toString(),
      ABUSE_THRESHOLD.toString(),
      ABUSE_WINDOW_SECONDS.toString(),
      JAIL_TTL_SECONDS.toString()
    )) as any;

    if (Array.isArray(result)) {
      const score = Number(result[0]) || 0;
      const jailed = Number(result[1]) === 1;
      return { score, jailed };
    }

    return { score: 0, jailed: false };
  } catch (err: any) {
    console.error(`[Record Abuse Error for IP ${cleanIp}]:`, err?.message || err);
    return { score: 0, jailed: false };
  }
}

export async function isIpJailedStrict(clientIp: string): Promise<boolean> {
  const cleanIp = normalizeClientIp(clientIp);
  const exists = await redisClient.exists(`jail:${cleanIp}`);
  return exists === 1;
}

export async function isIpJailed(clientIp: string): Promise<boolean> {
  try {
    return await isIpJailedStrict(clientIp);
  } catch (err: any) {
    console.error(`[IP Jail Check Error for ${clientIp}]:`, err?.message || err);
    return false;
  }
}

/**
 * Strict atomic unban used by operator admin endpoints: propagates Redis errors instead of reporting false success.
 * Returns true ONLY when an active jail key existed and was removed (abuse-only keys do not count as jailed).
 */
export async function unbanIpStrict(clientIp: string): Promise<boolean> {
  const validation = validateJailIpIdentity(clientIp);
  if (!validation.valid) {
    throw new Error(validation.reason);
  }
  const deleted = await redisClient.unbanJailAtomic(
    `jail:${validation.normalized}`,
    `abuse:${validation.normalized}`
  );
  return Number(deleted) > 0;
}

export async function unbanIp(clientIp: string): Promise<boolean> {
  try {
    return await unbanIpStrict(clientIp);
  } catch (err: any) {
    console.error(`[Admin Unban IP Error for ${clientIp}]:`, err?.message || err);
    return false;
  }
}

export interface JailedIpsPage {
  items: Array<{ ip: string; ttl: number }>;
  truncated: boolean;
}

/**
 * Bounded SCAN-based jail listing used by operator admin endpoints.
 * Propagates Redis errors instead of returning empty arrays.
 */
export async function getJailedIpsStrict(): Promise<JailedIpsPage> {
  const seen = new Set<string>();
  let cursor = '0';
  let iterations = 0;
  let truncated = false;

  do {
    iterations += 1;
    const [nextCursor, batch] = await redisClient.scan(
      cursor,
      'MATCH',
      'jail:*',
      'COUNT',
      '100'
    );
    cursor = nextCursor;

    for (const key of batch) {
      if (seen.size >= MAX_JAIL_SCAN_KEYS) {
        truncated = true;
        break;
      }
      seen.add(key);
    }

    if (truncated) break;
    if (cursor !== '0' && iterations >= MAX_JAIL_SCAN_ITERATIONS) {
      truncated = true;
      break;
    }
  } while (cursor !== '0');

  const keys = Array.from(seen);
  const items: Array<{ ip: string; ttl: number }> = [];
  const PIPELINE_BATCH_SIZE = 100;

  // R47: Bounded Redis pipeline batches only (no sequential fallback).
  // Reject null, incomplete, invalid, or failed pipeline responses; exclude only missing (-2) or expired (0) keys.
  // Active persistent keys (-1) are retained with ttl: -1.
  for (let i = 0; i < keys.length; i += PIPELINE_BATCH_SIZE) {
    const chunk = keys.slice(i, i + PIPELINE_BATCH_SIZE);
    const pipe = redisClient.pipeline();
    for (const key of chunk) {
      pipe.ttl(key);
    }
    const results = await pipe.exec();
    if (!Array.isArray(results) || results.length !== chunk.length) {
      throw new Error('Incomplete or invalid Redis pipeline response while listing jailed IPs.');
    }
    for (let j = 0; j < chunk.length; j += 1) {
      const entry = results[j];
      if (!Array.isArray(entry) || entry.length !== 2) {
        throw new Error('Malformed Redis pipeline entry while listing jailed IPs.');
      }
      const [err, rawTtl] = entry;
      if (err) throw err;
      if (typeof rawTtl !== 'number' || !Number.isSafeInteger(rawTtl) || rawTtl < -2) {
        throw new Error('Invalid or out-of-range integer TTL value returned by Redis pipeline.');
      }
      if (rawTtl === -2) {
        continue; // missing key (deleted or expired before TTL lookup)
      }
      // Preserve persistent (-1), near-zero (0), and positive (>0) remaining TTL values.
      items.push({ ip: chunk[j]!.replace(/^jail:/, ''), ttl: rawTtl });
    }
  }

  return { items, truncated };
}

export async function getJailedIps(): Promise<Array<{ ip: string; ttl: number }>> {
  try {
    const { items } = await getJailedIpsStrict();
    return items;
  } catch (err: any) {
    console.error('[Get Jailed IPs Error]:', err?.message || err);
    return [];
  }
}

export const ipJailMiddleware = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const targetPath = req.path || req.originalUrl || '';
  // R18: Exempt only operator admin recovery routes (protected by requireAuth + requireOperator).
  // POST /api/v1/analytics/telemetry and all data-plane routes enforce IP jail.
  if (isAdminPath(targetPath)) {
    return next();
  }

  try {
    const clientIp = (req as any).clientIp || getClientIp(req);
    (req as any).clientIp = clientIp;

    const banned = await isIpJailedStrict(clientIp);
    if (banned) {
      sendGatewayError(res, 403, 'ip_jailed', req);
      return;
    }

    next();
  } catch (err: any) {
    console.error('[IP Jail Fast-Check Error - Fail Open]:', err?.message || err);
    res.setHeader('X-Aegis-Jail-Degraded', 'true');
    next();
  }
};
