import net from 'node:net';

import type { NextFunction, Request, Response } from 'express';

import { redisClient } from '../config/redis.js';
import { sendGatewayError } from '../utils/errors.js';
import { cleanIpString, getClientIp, normalizeClientIp, truncateIpv6To64 } from '../utils/ip.js';
import { isAdminPath, isAnalyticsPath } from '../utils/routes.js';

const ABUSE_THRESHOLD = Number(process.env.ABUSE_THRESHOLD) || 3;
const ABUSE_WINDOW_SECONDS = Number(process.env.ABUSE_WINDOW_SECONDS) || 60;
const JAIL_TTL_SECONDS = Number(process.env.JAIL_TTL_SECONDS) || 600;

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

export async function isIpJailed(clientIp: string): Promise<boolean> {
  try {
    const cleanIp = normalizeClientIp(clientIp);
    const exists = await redisClient.exists(`jail:${cleanIp}`);
    return exists === 1;
  } catch (err: any) {
    console.error(`[IP Jail Check Error for ${clientIp}]:`, err?.message || err);
    return false;
  }
}

/**
 * Strict unban used by operator admin endpoints: propagates Redis errors instead of reporting false success.
 * Returns true ONLY when an active jail key existed and was removed (abuse-only keys do not count as jailed).
 */
export async function unbanIpStrict(clientIp: string): Promise<boolean> {
  const validation = validateJailIpIdentity(clientIp);
  if (!validation.valid) {
    throw new Error(validation.reason);
  }
  const jailDeleted = await redisClient.del(`jail:${validation.normalized}`);
  if (jailDeleted > 0) {
    await redisClient.del(`abuse:${validation.normalized}`);
    return true;
  }
  return false;
}

export async function unbanIp(clientIp: string): Promise<boolean> {
  try {
    return await unbanIpStrict(clientIp);
  } catch (err: any) {
    console.error(`[Admin Unban IP Error for ${clientIp}]:`, err?.message || err);
    return false;
  }
}

/**
 * Strict jail listing used by operator admin endpoints: propagates Redis errors instead of returning empty arrays.
 */
export async function getJailedIpsStrict(): Promise<Array<{ ip: string; ttl: number }>> {
  const keys = await redisClient.keys('jail:*');
  const jailedList: Array<{ ip: string; ttl: number }> = [];
  for (const key of keys) {
    const ip = key.replace(/^jail:/, '');
    const ttl = await redisClient.ttl(key);
    jailedList.push({ ip, ttl: ttl > 0 ? ttl : 0 });
  }
  return jailedList;
}

export async function getJailedIps(): Promise<Array<{ ip: string; ttl: number }>> {
  try {
    return await getJailedIpsStrict();
  } catch (err: any) {
    console.error('[Get Jailed IPs Error]:', err?.message || err);
    return [];
  }
}

export const ipJailMiddleware = async (req: Request, res: Response, next: NextFunction): Promise<void> => {
  const targetPath = req.path || req.originalUrl || '';
  if (isAdminPath(targetPath) || isAnalyticsPath(targetPath)) {
    return next();
  }

  try {
    const clientIp = (req as any).clientIp || getClientIp(req);
    (req as any).clientIp = clientIp;

    const banned = await isIpJailed(clientIp);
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
