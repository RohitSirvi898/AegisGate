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
  inFlight: number;
  probeInFlight: boolean;
}

export const BREAKER_FAILURE_THRESHOLD = Number(process.env.BREAKER_FAILURE_THRESHOLD) || 5;
export const BREAKER_COOLDOWN_MS = Number(process.env.BREAKER_COOLDOWN_MS) || 30000;
export const UPSTREAM_TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS) || 5000;
export const UPSTREAM_CONNECT_TIMEOUT_MS = Number(process.env.UPSTREAM_CONNECT_TIMEOUT_MS) || 2000;
export const MAX_INFLIGHT_PER_UPSTREAM = Number(process.env.MAX_INFLIGHT_PER_UPSTREAM) || 100;

const circuitBreakers = new Map<string, UpstreamCircuitBreaker>();

export function extractOrigin(targetUrl: string): string | null {
  try {
    const parsed = new URL(targetUrl);
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return null;
  }
}

export function getOrCreateCircuitBreaker(origin: string): UpstreamCircuitBreaker {
  let breaker = circuitBreakers.get(origin);
  if (!breaker) {
    breaker = {
      origin,
      state: 'CLOSED',
      consecutiveFailures: 0,
      lastStateChange: Date.now(),
      inFlight: 0,
      probeInFlight: false
    };
    circuitBreakers.set(origin, breaker);
  }
  return breaker;
}

export function recordUpstreamSuccess(origin: string): void {
  const breaker = getOrCreateCircuitBreaker(origin);
  breaker.consecutiveFailures = 0;
  if (breaker.state !== 'CLOSED') {
    breaker.state = 'CLOSED';
    breaker.lastStateChange = Date.now();
  }
}

export function recordUpstreamFailure(origin: string): void {
  const breaker = getOrCreateCircuitBreaker(origin);
  breaker.consecutiveFailures++;

  if (breaker.state !== 'OPEN' && breaker.consecutiveFailures >= BREAKER_FAILURE_THRESHOLD) {
    breaker.state = 'OPEN';
    breaker.lastStateChange = Date.now();
    console.warn(`⚠️ [Circuit Breaker] Trip to OPEN for origin '${origin}' (${breaker.consecutiveFailures} consecutive failures)`);
  }
}

const MAX_PROBE_RESPONSE_BYTES = 16 * 1024;

export interface SyntheticProbeOptions {
  agent?: http.Agent | https.Agent;
  skipPolicyValidation?: boolean;
}

export function launchSyntheticHealthProbe(
  origin: string,
  healthCheckPath?: string,
  probeOptions?: SyntheticProbeOptions
): void {
  const breaker = getOrCreateCircuitBreaker(origin);
  const rawPath = healthCheckPath === undefined ? '/' : healthCheckPath;
  // Reject invalid, non-leading-slash, control-char, backslash, or authority-changing probe paths
  if (
    typeof rawPath !== 'string' ||
    !rawPath.startsWith('/') ||
    rawPath.startsWith('//') ||
    rawPath.includes('\\') ||
    /[\x00-\x1f\x7f\s]/.test(rawPath)
  ) {
    breaker.state = 'OPEN';
    breaker.lastStateChange = Date.now();
    breaker.probeInFlight = false;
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
    breaker.state = 'OPEN';
    breaker.lastStateChange = Date.now();
    breaker.probeInFlight = false;
    return;
  }

  if (parsedProbe.origin !== parsedOrigin.origin) {
    breaker.state = 'OPEN';
    breaker.lastStateChange = Date.now();
    breaker.probeInFlight = false;
    return;
  }

  if (!probeOptions?.skipPolicyValidation) {
    const check = validateTargetUrl(probeUrl);
    if (!check.valid) {
      breaker.state = 'OPEN';
      breaker.lastStateChange = Date.now();
      breaker.probeInFlight = false;
      console.warn(`❌ [Circuit Breaker] Probe rejected by SSRF policy: ${check.reason}`);
      return;
    }
  }

  const isHttps = parsedProbe.protocol === 'https:';
  const requestModule = isHttps ? https : http;
  const agent = probeOptions?.agent ?? getSsrfSafeAgent(parsedProbe.toString());

  let settled = false;
  let deadlineTimer: NodeJS.Timeout | null = null;
  let activeReq: http.ClientRequest | null = null;

  const settleFailure = (reason: string) => {
    if (settled) return;
    settled = true;
    if (deadlineTimer) {
      clearTimeout(deadlineTimer);
      deadlineTimer = null;
    }
    breaker.state = 'OPEN';
    breaker.lastStateChange = Date.now();
    breaker.probeInFlight = false;
    console.warn(`❌ [Circuit Breaker] Probe failed for origin '${parsedOrigin.origin}': ${reason}. Circuit remains OPEN.`);
  };

  const settleSuccess = (statusCode: number) => {
    if (settled) return;
    settled = true;
    if (deadlineTimer) {
      clearTimeout(deadlineTimer);
      deadlineTimer = null;
    }
    breaker.state = 'CLOSED';
    breaker.consecutiveFailures = 0;
    breaker.probeInFlight = false;
    breaker.lastStateChange = Date.now();
    console.log(`✅ [Circuit Breaker] Probe succeeded (${statusCode}) for origin '${parsedOrigin.origin}'. Circuit is now CLOSED.`);
  };

  try {
    const req = requestModule.request(
      {
        protocol: parsedProbe.protocol,
        hostname: parsedProbe.hostname,
        port: parsedProbe.port || (isHttps ? 443 : 80),
        path: parsedProbe.pathname + parsedProbe.search,
        method: 'GET',
        agent,
        timeout: UPSTREAM_TIMEOUT_MS,
        headers: {
          'User-Agent': 'AegisGate-HealthProbe/2.1',
          'Accept': '*/*'
        }
      },
      (res) => {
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
          // Redirects (3xx) are NOT followed server-side; only completed < 500 responses close the breaker.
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

    // Total probe deadline covering DNS, connect, headers, and body completion
    deadlineTimer = setTimeout(() => {
      settleFailure('probe_deadline_exceeded');
      activeReq?.destroy(new Error('Synthetic health probe deadline exceeded'));
    }, UPSTREAM_TIMEOUT_MS);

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

// State transitions: CLOSED -> OPEN (on threshold failures), OPEN -> HALF_OPEN (after cooldown), HALF_OPEN -> CLOSED (probe success)
export function checkCircuitAndBulkhead(
  origin: string,
  healthCheckPath?: string
): { allowed: true } | { allowed: false; reason: 'upstream_saturated' | 'upstream_unavailable' } {
  const breaker = getOrCreateCircuitBreaker(origin);

  if (breaker.inFlight >= MAX_INFLIGHT_PER_UPSTREAM) {
    return { allowed: false, reason: 'upstream_saturated' };
  }

  const now = Date.now();

  if (breaker.state === 'OPEN') {
    if (now - breaker.lastStateChange >= BREAKER_COOLDOWN_MS) {
      breaker.state = 'HALF_OPEN';
      breaker.lastStateChange = now;
    } else {
      return { allowed: false, reason: 'upstream_unavailable' };
    }
  }

  if (breaker.state === 'HALF_OPEN') {
    if (!breaker.probeInFlight) {
      breaker.probeInFlight = true;
      launchSyntheticHealthProbe(origin, healthCheckPath);
    }
    return { allowed: false, reason: 'upstream_unavailable' };
  }

  return { allowed: true };
}

export function trackInFlightRequest(origin: string, res: Response | ServerResponse): () => void {
  const breaker = getOrCreateCircuitBreaker(origin);
  breaker.inFlight++;

  let released = false;
  const release = () => {
    if (!released) {
      released = true;
      breaker.inFlight = Math.max(0, breaker.inFlight - 1);
    }
  };

  res.on('finish', () => {
    release();
    if ((res as any).__aegisFailureRecorded) {
      return;
    }
    if (res.statusCode >= 500) {
      recordUpstreamFailure(origin);
    } else {
      recordUpstreamSuccess(origin);
    }
  });

  res.on('close', () => {
    release();
  });

  return release;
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

    const result = checkCircuitAndBulkhead(origin, healthCheckPath);
    if (!result.allowed) {
      sendGatewayError(res, 503, result.reason, req);
      return;
    }

    trackInFlightRequest(origin, res);
    (req as any).upstreamOrigin = origin;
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
  if (resolvedOrigin) {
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
}
