import http, { ServerResponse } from 'node:http';
import https from 'node:https';

import type { NextFunction, Request, Response } from 'express';

import { sendGatewayError } from '../utils/errors.js';
import { getSsrfSafeAgent, validateTargetUrl } from '../utils/ssrf.js';

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface UpstreamCircuitBreaker {
  origin: string;
  state: CircuitState;
  consecutiveFailures: number;
  lastStateChange: number;
  lastActivity: number;
  generation: number;
  inFlight: number;
  probeInFlight: boolean;
}

export interface BreakerTicket {
  origin: string;
  generation: number;
  released: boolean;
  outcomeRecorded: boolean;
}

function parseBoundedPositiveIntEnv(name: string, fallback: number, max: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === '') return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`FATAL: Environment variable ${name} must be a positive integer between 1 and ${max}.`);
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > max) {
    throw new Error(`FATAL: Environment variable ${name} must be a positive integer between 1 and ${max}.`);
  }
  return parsed;
}

export const BREAKER_FAILURE_THRESHOLD = parseBoundedPositiveIntEnv('BREAKER_FAILURE_THRESHOLD', 5, 100);
export const BREAKER_COOLDOWN_MS = parseBoundedPositiveIntEnv('BREAKER_COOLDOWN_MS', 30_000, 300_000);
export const UPSTREAM_TIMEOUT_MS = parseBoundedPositiveIntEnv('UPSTREAM_TIMEOUT_MS', 5_000, 30_000);
export const UPSTREAM_CONNECT_TIMEOUT_MS = Math.min(
  UPSTREAM_TIMEOUT_MS,
  parseBoundedPositiveIntEnv('UPSTREAM_CONNECT_TIMEOUT_MS', 2_000, 30_000)
);
export const MAX_INFLIGHT_PER_UPSTREAM = parseBoundedPositiveIntEnv('MAX_INFLIGHT_PER_UPSTREAM', 100, 10_000);
export const MAX_INFLIGHT_GLOBAL = parseBoundedPositiveIntEnv('MAX_INFLIGHT_GLOBAL', 256, 20_000);
export const MAX_TRACKED_ORIGINS = parseBoundedPositiveIntEnv('MAX_TRACKED_ORIGINS', 1024, 10_000);
export const ORIGIN_IDLE_RETENTION_MS = parseBoundedPositiveIntEnv('ORIGIN_IDLE_RETENTION_MS', 600_000, 86_400_000);

const circuitBreakers = new Map<string, UpstreamCircuitBreaker>();
let globalInFlight = 0;

export function getGlobalInFlightCount(): number {
  return globalInFlight;
}

export function extractOrigin(targetUrl: string): string | null {
  try {
    const parsed = new URL(targetUrl);
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return null;
  }
}

function pruneIdleOrigins(now: number): number {
  let removed = 0;
  for (const [key, breaker] of circuitBreakers) {
    if (breaker.inFlight > 0 || breaker.probeInFlight) continue;
    if (now - breaker.lastActivity < ORIGIN_IDLE_RETENTION_MS) continue;
    // R31: Protect OPEN/HALF_OPEN during cooldown, but allow retiring truly idle entries past cooldown + retention.
    if (
      (breaker.state === 'OPEN' || breaker.state === 'HALF_OPEN') &&
      now - breaker.lastStateChange < BREAKER_COOLDOWN_MS + ORIGIN_IDLE_RETENTION_MS
    ) {
      continue;
    }
    circuitBreakers.delete(key);
    removed++;
    if (circuitBreakers.size < MAX_TRACKED_ORIGINS) break;
  }
  return removed;
}

export function getOrCreateCircuitBreaker(origin: string): UpstreamCircuitBreaker {
  const now = Date.now();
  let breaker = circuitBreakers.get(origin);
  if (breaker) {
    breaker.lastActivity = now;
    return breaker;
  }

  if (circuitBreakers.size >= MAX_TRACKED_ORIGINS) {
    pruneIdleOrigins(now);
  }

  breaker = {
    origin,
    state: 'CLOSED',
    consecutiveFailures: 0,
    lastStateChange: now,
    lastActivity: now,
    generation: 1,
    inFlight: 0,
    probeInFlight: false
  };
  circuitBreakers.set(origin, breaker);
  return breaker;
}

function tryGetOrCreateCircuitBreaker(origin: string): UpstreamCircuitBreaker | null {
  const now = Date.now();
  const existing = circuitBreakers.get(origin);
  if (existing) {
    existing.lastActivity = now;
    return existing;
  }

  if (circuitBreakers.size >= MAX_TRACKED_ORIGINS) {
    pruneIdleOrigins(now);
    if (circuitBreakers.size >= MAX_TRACKED_ORIGINS) {
      return null;
    }
  }

  const breaker: UpstreamCircuitBreaker = {
    origin,
    state: 'CLOSED',
    consecutiveFailures: 0,
    lastStateChange: now,
    lastActivity: now,
    generation: 1,
    inFlight: 0,
    probeInFlight: false
  };
  circuitBreakers.set(origin, breaker);
  return breaker;
}

/**
 * Records a completed healthy (<500) upstream outcome.
 * When `expectedGeneration` is supplied, stale callbacks from an earlier generation
 * (e.g. a request that started before the circuit tripped OPEN) are safely ignored.
 */
export function recordUpstreamSuccess(origin: string, expectedGeneration?: number): void {
  const breaker = getOrCreateCircuitBreaker(origin);
  if (expectedGeneration !== undefined && expectedGeneration !== breaker.generation) {
    return;
  }
  breaker.lastActivity = Date.now();
  breaker.consecutiveFailures = 0;
  if (breaker.state !== 'CLOSED') {
    breaker.state = 'CLOSED';
    breaker.lastStateChange = Date.now();
    breaker.generation += 1;
  }
}

/**
 * Records a genuine upstream failure (5xx, connect/DNS/TLS/reset/timeout/premature close).
 * When `expectedGeneration` is supplied, stale callbacks from an earlier generation are ignored.
 */
export function recordUpstreamFailure(origin: string, expectedGeneration?: number): void {
  const breaker = getOrCreateCircuitBreaker(origin);
  if (expectedGeneration !== undefined && expectedGeneration !== breaker.generation) {
    return;
  }
  breaker.lastActivity = Date.now();
  breaker.consecutiveFailures += 1;

  if (breaker.state !== 'OPEN' && breaker.consecutiveFailures >= BREAKER_FAILURE_THRESHOLD) {
    breaker.state = 'OPEN';
    breaker.lastStateChange = Date.now();
    breaker.generation += 1;
    console.warn(`⚠️ [Circuit Breaker] Trip to OPEN for origin '${origin}' (${breaker.consecutiveFailures} consecutive failures)`);
  }
}

export function releaseBreakerPermit(ticket: BreakerTicket): void {
  if (ticket.released) return;
  ticket.released = true;
  const breaker = circuitBreakers.get(ticket.origin);
  if (breaker) {
    breaker.inFlight = Math.max(0, breaker.inFlight - 1);
    breaker.lastActivity = Date.now();
  }
  globalInFlight = Math.max(0, globalInFlight - 1);
}

export function recordTicketOutcome(
  ticket: BreakerTicket,
  outcome: 'success' | 'failure' | 'neutral'
): void {
  if (ticket.outcomeRecorded) return;
  ticket.outcomeRecorded = true;
  if (outcome === 'success') {
    recordUpstreamSuccess(ticket.origin, ticket.generation);
  } else if (outcome === 'failure') {
    recordUpstreamFailure(ticket.origin, ticket.generation);
  }
}

const MAX_PROBE_RESPONSE_BYTES = 16 * 1024;

export interface SyntheticProbeOptions {
  agent?: http.Agent | https.Agent;
  skipPolicyValidation?: boolean;
  ticket?: BreakerTicket;
}

export function launchSyntheticHealthProbe(
  origin: string,
  healthCheckPath?: string,
  probeOptions?: SyntheticProbeOptions
): void {
  const breaker = getOrCreateCircuitBreaker(origin);
  const probeGeneration = probeOptions?.ticket?.generation ?? breaker.generation;
  const rawPath = healthCheckPath === undefined ? '/' : healthCheckPath;

  let probeTicket = probeOptions?.ticket;
  let acquiredHere = false;

  const releaseProbeResources = () => {
    const current = circuitBreakers.get(origin);
    if (current && current.generation === probeGeneration) {
      current.probeInFlight = false;
    }
    if (probeTicket && (acquiredHere || probeOptions?.ticket)) {
      releaseBreakerPermit(probeTicket);
    }
  };

  if (
    typeof rawPath !== 'string' ||
    !rawPath.startsWith('/') ||
    rawPath.startsWith('//') ||
    rawPath.includes('\\') ||
    /[\x00-\x1f\x7f\s]/.test(rawPath)
  ) {
    if (breaker.generation === probeGeneration) {
      breaker.state = 'OPEN';
      breaker.lastStateChange = Date.now();
      breaker.generation += 1;
      breaker.probeInFlight = false;
    }
    if (probeTicket) releaseBreakerPermit(probeTicket);
    console.warn(`❌ [Circuit Breaker] Probe rejected invalid path for origin '${origin}'.`);
    return;
  }

  const probePath = rawPath;
  const probeUrl = `${origin}${probePath}`;

  let parsedOrigin: URL;
  let parsedProbe: URL;
  try {
    parsedOrigin = new URL(origin);
    parsedProbe = new URL(probeUrl);
  } catch {
    if (breaker.generation === probeGeneration) {
      breaker.state = 'OPEN';
      breaker.lastStateChange = Date.now();
      breaker.generation += 1;
      breaker.probeInFlight = false;
    }
    if (probeTicket) releaseBreakerPermit(probeTicket);
    return;
  }

  if (parsedProbe.origin !== parsedOrigin.origin) {
    if (breaker.generation === probeGeneration) {
      breaker.state = 'OPEN';
      breaker.lastStateChange = Date.now();
      breaker.generation += 1;
      breaker.probeInFlight = false;
    }
    if (probeTicket) releaseBreakerPermit(probeTicket);
    return;
  }

  if (!probeOptions?.skipPolicyValidation) {
    const check = validateTargetUrl(probeUrl);
    if (!check.valid) {
      if (breaker.generation === probeGeneration) {
        breaker.state = 'OPEN';
        breaker.lastStateChange = Date.now();
        breaker.generation += 1;
        breaker.probeInFlight = false;
      }
      if (probeTicket) releaseBreakerPermit(probeTicket);
      console.warn(`❌ [Circuit Breaker] Probe rejected by SSRF policy: ${check.reason}`);
      return;
    }
  }

  // Acquire shared global + per-origin permit if caller did not supply one.
  if (!probeTicket) {
    if (breaker.inFlight >= MAX_INFLIGHT_PER_UPSTREAM || globalInFlight >= MAX_INFLIGHT_GLOBAL) {
      // Under saturation, defer probe without latching probeInFlight forever.
      breaker.probeInFlight = false;
      return;
    }
    breaker.inFlight += 1;
    globalInFlight += 1;
    acquiredHere = true;
    probeTicket = {
      origin,
      generation: probeGeneration,
      released: false,
      outcomeRecorded: false
    };
  }

  const isHttps = parsedProbe.protocol === 'https:';
  const requestModule = isHttps ? https : http;
  const agent = probeOptions?.agent ?? getSsrfSafeAgent(parsedProbe.toString());

  let settled = false;
  let connected = false;
  let connectTimer: NodeJS.Timeout | null = null;
  let deadlineTimer: NodeJS.Timeout | null = null;
  let activeReq: http.ClientRequest | null = null;

  const clearProbeTimers = () => {
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
    if (deadlineTimer) {
      clearTimeout(deadlineTimer);
      deadlineTimer = null;
    }
  };

  const settleFailure = (reason: string) => {
    if (settled) return;
    settled = true;
    clearProbeTimers();
    const current = circuitBreakers.get(origin);
    if (current && current.generation === probeGeneration) {
      current.state = 'OPEN';
      current.lastStateChange = Date.now();
      current.generation += 1;
      current.probeInFlight = false;
    }
    releaseProbeResources();
    console.warn(`❌ [Circuit Breaker] Probe failed for origin '${parsedOrigin.origin}': ${reason}. Circuit remains OPEN.`);
  };

  const settleSuccess = (statusCode: number) => {
    if (settled) return;
    settled = true;
    clearProbeTimers();
    const current = circuitBreakers.get(origin);
    if (current && current.generation === probeGeneration) {
      current.state = 'CLOSED';
      current.consecutiveFailures = 0;
      current.probeInFlight = false;
      current.lastStateChange = Date.now();
      current.generation += 1;
    }
    releaseProbeResources();
    console.log(`✅ [Circuit Breaker] Probe succeeded (${statusCode}) for origin '${parsedOrigin.origin}'. Circuit is now CLOSED.`);
  };

  try {
    const cleanHostname = parsedProbe.hostname.startsWith('[') && parsedProbe.hostname.endsWith(']')
      ? parsedProbe.hostname.slice(1, -1)
      : parsedProbe.hostname;
    const req = requestModule.request(
      {
        protocol: parsedProbe.protocol,
        hostname: cleanHostname,
        port: parsedProbe.port || (isHttps ? 443 : 80),
        path: parsedProbe.pathname + parsedProbe.search,
        method: 'GET',
        agent,
        servername: isHttps ? cleanHostname : undefined,
        headers: {
          'Host': parsedProbe.host,
          'User-Agent': 'AegisGate-HealthProbe/2.1',
          'Accept': '*/*'
        }
      },
      (res) => {
        connected = true;
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
        const statusCode = res.statusCode || 500;
        let bytesRead = 0;
        let oversized = false;
        let completed = false;

        res.on('data', (chunk: Buffer) => {
          bytesRead += chunk.length;
          if (bytesRead > MAX_PROBE_RESPONSE_BYTES) {
            oversized = true;
            res.destroy();
            settleFailure('response_too_large');
          }
        });

        res.on('aborted', () => {
          if (!oversized) {
            settleFailure('response_aborted');
          }
        });

        res.on('error', (err) => {
          if (!oversized) {
            settleFailure(err.message || 'response_error');
          }
        });

        res.on('end', () => {
          completed = true;
          if (oversized) return;
          if (statusCode < 500) {
            settleSuccess(statusCode);
          } else {
            settleFailure(`http_${statusCode}`);
          }
        });

        res.on('close', () => {
          if (!completed && !oversized) {
            settleFailure('response_closed_incomplete');
          }
        });
      }
    );
    activeReq = req;

    // R31: Enforce both connect deadline (queue + DNS + TCP + TLS) and total deadline on probes.
    connectTimer = setTimeout(() => {
      if (!connected) {
        settleFailure('probe_connect_timeout');
        activeReq?.destroy(new Error('Synthetic health probe connect timeout'));
      }
    }, UPSTREAM_CONNECT_TIMEOUT_MS);
    connectTimer.unref?.();

    deadlineTimer = setTimeout(() => {
      settleFailure('probe_deadline_exceeded');
      activeReq?.destroy(new Error('Synthetic health probe deadline exceeded'));
    }, UPSTREAM_TIMEOUT_MS);
    deadlineTimer.unref?.();

    req.on('socket', (socket) => {
      if (isHttps) {
        socket.once('secureConnect', () => {
          connected = true;
          if (connectTimer) {
            clearTimeout(connectTimer);
            connectTimer = null;
          }
        });
      } else {
        socket.once('connect', () => {
          connected = true;
          if (connectTimer) {
            clearTimeout(connectTimer);
            connectTimer = null;
          }
        });
      }
      if (!socket.connecting) {
        connected = true;
        if (connectTimer) {
          clearTimeout(connectTimer);
          connectTimer = null;
        }
      }
    });

    req.on('timeout', () => {
      settleFailure('socket_timeout');
      req.destroy(new Error('Synthetic health probe timed out'));
    });

    req.on('error', (err) => {
      settleFailure(err.message || 'request_error');
    });

    req.end();
  } catch (err: any) {
    settleFailure(err?.message || 'init_error');
  }
}

export type AdmissionResult =
  | { allowed: true; ticket: BreakerTicket }
  | { allowed: false; reason: 'upstream_saturated' | 'upstream_unavailable' };

/**
 * Synchronous admission check + permit acquisition (no awaits between check and increment).
 */
export function acquireBreakerPermit(
  origin: string,
  healthCheckPath?: string,
  probeOptions?: SyntheticProbeOptions
): AdmissionResult {
  const breaker = tryGetOrCreateCircuitBreaker(origin);
  if (!breaker) {
    return { allowed: false, reason: 'upstream_saturated' };
  }

  const now = Date.now();
  breaker.lastActivity = now;

  if (breaker.state === 'OPEN') {
    if (now - breaker.lastStateChange >= BREAKER_COOLDOWN_MS) {
      breaker.state = 'HALF_OPEN';
      breaker.lastStateChange = now;
      breaker.generation += 1;
    } else {
      return { allowed: false, reason: 'upstream_unavailable' };
    }
  }

  if (breaker.state === 'HALF_OPEN') {
    if (!breaker.probeInFlight) {
      if (breaker.inFlight >= MAX_INFLIGHT_PER_UPSTREAM || globalInFlight >= MAX_INFLIGHT_GLOBAL) {
        return { allowed: false, reason: 'upstream_saturated' };
      }
      breaker.probeInFlight = true;
      breaker.inFlight += 1;
      globalInFlight += 1;
      const probeTicket: BreakerTicket = {
        origin,
        generation: breaker.generation,
        released: false,
        outcomeRecorded: false
      };
      launchSyntheticHealthProbe(origin, healthCheckPath, { ...probeOptions, ticket: probeTicket });
    }
    return { allowed: false, reason: 'upstream_unavailable' };
  }

  if (breaker.inFlight >= MAX_INFLIGHT_PER_UPSTREAM || globalInFlight >= MAX_INFLIGHT_GLOBAL) {
    return { allowed: false, reason: 'upstream_saturated' };
  }

  breaker.inFlight += 1;
  globalInFlight += 1;

  return {
    allowed: true,
    ticket: {
      origin,
      generation: breaker.generation,
      released: false,
      outcomeRecorded: false
    }
  };
}

// Backward-compatible wrapper retained for existing tests/helpers.
export function checkCircuitAndBulkhead(
  origin: string,
  healthCheckPath?: string
): { allowed: true } | { allowed: false; reason: 'upstream_saturated' | 'upstream_unavailable' } {
  const result = acquireBreakerPermit(origin, healthCheckPath);
  if (result.allowed) {
    // Legacy callers track permits separately via trackInFlightRequest; release immediately to avoid double-counting.
    releaseBreakerPermit(result.ticket);
    return { allowed: true };
  }
  return result;
}

export function trackInFlightRequest(origin: string, res: Response | ServerResponse): () => void {
  const breaker = getOrCreateCircuitBreaker(origin);
  breaker.inFlight += 1;
  globalInFlight += 1;
  const ticket: BreakerTicket = {
    origin,
    generation: breaker.generation,
    released: false,
    outcomeRecorded: false
  };

  res.on('finish', () => {
    releaseBreakerPermit(ticket);
    if ((res as any).__aegisFailureRecorded) {
      return;
    }
    if (res.statusCode >= 500) {
      recordTicketOutcome(ticket, 'failure');
    } else {
      recordTicketOutcome(ticket, 'success');
    }
  });

  res.on('close', () => {
    releaseBreakerPermit(ticket);
  });

  return () => releaseBreakerPermit(ticket);
}

export function createCircuitBreakerMiddleware(healthCheckPath?: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const targetUrl = (req as any).targetUrl || (req as any).baseUrl;
    if (!targetUrl || typeof targetUrl !== 'string') {
      return next();
    }

    const origin = extractOrigin(targetUrl);
    if (!origin) {
      return next();
    }

    const admission = acquireBreakerPermit(origin, healthCheckPath);
    if (!admission.allowed) {
      // R29: Settle any active cache leader promptly on local breaker rejection.
      const leader = (req as any).cacheLeader as { settle?: (val: null) => void } | undefined;
      if (leader && typeof leader.settle === 'function') {
        leader.settle(null);
      }
      sendGatewayError(res, 503, admission.reason, req);
      return;
    }

    (req as any).upstreamOrigin = origin;
    (req as any).breakerTicket = admission.ticket;
    next();
  };
}

export function handleProxyError(
  err: any,
  req: Request,
  res: Response | ServerResponse,
  origin?: string
): void {
  const resolvedOrigin = origin || (req as any).upstreamOrigin || extractOrigin((req as any).targetUrl || '');
  const ticket = (req as any).breakerTicket as BreakerTicket | undefined;
  if (ticket) {
    recordTicketOutcome(ticket, 'failure');
    releaseBreakerPermit(ticket);
  } else if (resolvedOrigin) {
    (res as any).__aegisFailureRecorded = true;
    recordUpstreamFailure(resolvedOrigin);
  }

  if (res instanceof ServerResponse && !res.headersSent) {
    const errorCode = err?.code || '';
    const errorMessage = (err?.message || '').toLowerCase();

    if (errorCode === 'ETIMEDOUT' || errorCode === 'ESOCKETTIMEDOUT' || errorMessage.includes('timeout')) {
      sendGatewayError(res, 504, 'upstream_timeout', req);
      return;
    }

    sendGatewayError(res, 503, 'upstream_unavailable', req);
  }
}

export function getCircuitBreakerState(origin: string): Readonly<UpstreamCircuitBreaker> | undefined {
  return circuitBreakers.get(origin);
}

export function getAllCircuitBreakers(): UpstreamCircuitBreaker[] {
  return Array.from(circuitBreakers.values());
}

export function resetAllCircuitBreakers(): void {
  circuitBreakers.clear();
  globalInFlight = 0;
}
