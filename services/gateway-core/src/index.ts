import './config/env.js';

import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import mongoose from 'mongoose';

import { validateRuntimeConfig, type RuntimeConfig } from './config/env.js';
import { initQueue, isQueuePublisherReady, shutdownQueue } from './config/queue.js';
import { redisClient } from './config/redis.js';
import { authenticateAndAuthorize } from './middleware/authenticate.js';
import { createCircuitBreakerMiddleware } from './middleware/circuitBreaker.js';
import { ingressBodyMiddleware, ingressFramingCheckMiddleware } from './middleware/ingressBody.js';
import { ipJailMiddleware } from './middleware/ipJail.js';
import { rateLimiter, tenantRateLimiter } from './middleware/rateLimiter.js';
import { resolveProjectMiddleware } from './middleware/resolveProject.js';
import { createResponseCacheMiddleware } from './middleware/responseCache.js';
import { securityFilter } from './middleware/securityFilter.js';
import { forwardToUpstream } from './middleware/upstreamProxy.js';
import { adminRouter } from './routes/admin.js';
import { analyticsRouter } from './routes/analytics.js';
import { authRouter } from './routes/auth.js';
import { projectsRouter } from './routes/projects.js';
import { usersRouter } from './routes/users.js';
import { getOrSetRequestId, requestIdMiddleware, sendGatewayError } from './utils/errors.js';
import { getClientIp, getClientIpFull } from './utils/ip.js';
import { latencyTracker } from './utils/latencyTracker.js';
import { isAmbiguousPath, isHealthPath, isReservedNamespacePath, normalizeRoutePath, RESERVED_NAMESPACE_PREFIXES } from './utils/routes.js';
import {
  ssrfHttpAgent,
  ssrfHttpsAgent,
  validateTargetUrl,
  type SafeLookupOptions
} from './utils/ssrf.js';

const DEFAULT_CORS_ORIGINS = ['http://localhost:5173', 'http://127.0.0.1:5173'];

export function getAllowedCorsOrigins(): Set<string> {
  const raw = process.env.CORS_ALLOWED_ORIGINS;
  if (!raw || raw.trim() === '') {
    return new Set(DEFAULT_CORS_ORIGINS);
  }
  const origins = raw
    .split(',')
    .map((o) => o.trim())
    .filter((o) => o.length > 0 && o !== '*');
  return new Set(origins.length > 0 ? origins : DEFAULT_CORS_ORIGINS);
}

export interface DependencyHealthSnapshot {
  mongo: boolean;
  redis: boolean;
  rabbitmq: boolean;
  checkedAtMs: number;
}

export interface DependencyCheckProbes {
  checkMongo?: () => Promise<boolean>;
  checkRedis?: () => Promise<boolean>;
  checkRabbit?: () => boolean;
}

export interface GatewayLifecycle {
  isInitialized(): boolean;
  isShuttingDown(): boolean;
  markInitialized(): void;
  markShuttingDown(): void;
  getReadiness(): Promise<{ ready: boolean; checks: { mongo: 'ok' | 'unavailable'; redis: 'ok' | 'unavailable'; rabbitmq: 'ok' | 'unavailable' } }>;
  startRefresh(intervalMs?: number): void;
  stopRefresh(): void;
}

const DEFAULT_HEALTH_CACHE_TTL_MS = 2_000;
const DEFAULT_PROBE_TIMEOUT_MS = 1_000;

async function withTimeoutBool(fn: () => Promise<boolean>, timeoutMs: number): Promise<boolean> {
  let timer: NodeJS.Timeout | null = null;
  try {
    return await Promise.race([
      fn().catch(() => false),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), timeoutMs);
        timer.unref?.();
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function createGatewayLifecycle(options?: {
  initiallyInitialized?: boolean;
  cacheTtlMs?: number;
  probeTimeoutMs?: number;
  probes?: DependencyCheckProbes;
}): GatewayLifecycle {
  let initialized = options?.initiallyInitialized ?? true;
  let shuttingDown = false;
  const cacheTtlMs = options?.cacheTtlMs ?? DEFAULT_HEALTH_CACHE_TTL_MS;
  const probeTimeoutMs = options?.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;

  let snapshot: DependencyHealthSnapshot = {
    mongo: false,
    redis: false,
    rabbitmq: false,
    checkedAtMs: 0
  };
  let mongoInflight: Promise<boolean> | null = null;
  let redisInflight: Promise<boolean> | null = null;
  let inflight: Promise<DependencyHealthSnapshot> | null = null;
  let refreshTimer: NodeJS.Timeout | null = null;

  const checkMongo = options?.probes?.checkMongo ?? (async () => {
    if (mongoose.connection.readyState !== 1 || !mongoose.connection.db) return false;
    await mongoose.connection.db.admin().ping();
    return true;
  });

  const checkRedis = options?.probes?.checkRedis ?? (async () => {
    if (redisClient.status !== 'ready') return false;
    const pong = await redisClient.ping();
    return pong === 'PONG';
  });

  const checkRabbit = options?.probes?.checkRabbit ?? (() => isQueuePublisherReady());

  // R49: Permit at most ONE outstanding underlying probe per dependency so timed-out
  // probes never accumulate concurrently against a stalled MongoDB or Redis.
  const runSingleFlightProbe = (
    current: Promise<boolean> | null,
    setCurrent: (p: Promise<boolean> | null) => void,
    fn: () => Promise<boolean>
  ): Promise<boolean> => {
    const p = current ?? fn()
      .catch(() => false)
      .finally(() => { setCurrent(null); });
    if (!current) setCurrent(p);
    return withTimeoutBool(() => p, probeTimeoutMs);
  };

  const runChecks = async (): Promise<DependencyHealthSnapshot> => {
    if (inflight) return inflight;
    inflight = (async () => {
      try {
        const [mongoOk, redisOk] = await Promise.all([
          runSingleFlightProbe(mongoInflight, (p) => { mongoInflight = p; }, checkMongo),
          runSingleFlightProbe(redisInflight, (p) => { redisInflight = p; }, checkRedis)
        ]);
        const rabbitOk = Boolean(checkRabbit());
        // R49: Never update snapshot to healthy after shutdown begins.
        if (!shuttingDown) {
          snapshot = {
            mongo: mongoOk,
            redis: redisOk,
            rabbitmq: rabbitOk,
            checkedAtMs: Date.now()
          };
        }
        return snapshot;
      } finally {
        inflight = null;
      }
    })();
    return inflight;
  };

  return {
    isInitialized: () => initialized,
    isShuttingDown: () => shuttingDown,
    markInitialized: () => {
      if (!shuttingDown) initialized = true;
    },
    markShuttingDown: () => {
      shuttingDown = true;
    },
    getReadiness: async () => {
      if (shuttingDown || !initialized) {
        return {
          ready: false,
          checks: {
            mongo: snapshot.mongo ? 'ok' : 'unavailable',
            redis: snapshot.redis ? 'ok' : 'unavailable',
            rabbitmq: snapshot.rabbitmq ? 'ok' : 'unavailable'
          }
        };
      }
      const now = Date.now();
      const stale = snapshot.checkedAtMs === 0 || now - snapshot.checkedAtMs > cacheTtlMs;
      const current = stale ? await runChecks() : snapshot;
      const ready = initialized && !shuttingDown && current.mongo && current.redis && current.rabbitmq;
      return {
        ready,
        checks: {
          mongo: current.mongo ? 'ok' : 'unavailable',
          redis: current.redis ? 'ok' : 'unavailable',
          rabbitmq: current.rabbitmq ? 'ok' : 'unavailable'
        }
      };
    },
    startRefresh: (intervalMs = Math.max(500, Math.floor(cacheTtlMs / 2))) => {
      if (refreshTimer || shuttingDown) return;
      void runChecks();
      refreshTimer = setInterval(() => {
        if (shuttingDown) return;
        void runChecks();
      }, intervalMs);
      refreshTimer.unref?.();
    },
    stopRefresh: () => {
      if (refreshTimer) {
        clearInterval(refreshTimer);
        refreshTimer = null;
      }
    }
  };
}

export interface CreateAppOptions {
  /**
   * TEST-ONLY outbound agent, DNS, and target-validation overrides for isolated local fixture tests.
   * Never populated from environment variables, requests, or persisted tenant settings.
   */
  testHttpAgent?: http.Agent;
  testHttpsAgent?: https.Agent;
  testDnsOptions?: SafeLookupOptions;
  testValidateTarget?: (rawUrl: string) => { valid: boolean; reason?: string; canonicalUrl?: string; protocol?: string; hostname?: string; port?: number };
  /**
   * Optional lifecycle controller (defaults to initialized=true for standalone createApp() tests).
   */
  lifecycle?: GatewayLifecycle;
}

const HOP_BY_HOP_HEADERS = new Set<string>([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade'
]);

const EXACT_STRIP_HEADERS = new Set<string>([
  'forwarded',
  'x-real-ip',
  'x-aegis-api-key',
  'x-api-key',
  'x-shielded-by',
  'expect'
]);

/**
 * R09: Sanitize outgoing request headers BEFORE invoking upstream forwarding.
 */
function sanitizeOutboundProxyHeaders(req: Request, _res: Response, next: NextFunction): void {
  const connectionNominated = new Set<string>();
  const rawConnection = req.headers['connection'];
  if (rawConnection) {
    const connStr = Array.isArray(rawConnection) ? rawConnection.join(',') : rawConnection;
    for (const token of connStr.split(',')) {
      const normalized = token.trim().toLowerCase();
      if (normalized) connectionNominated.add(normalized);
    }
  }

  for (const key of Object.keys(req.headers)) {
    const lower = key.toLowerCase();
    if (lower !== 'transfer-encoding' && (HOP_BY_HOP_HEADERS.has(lower) || connectionNominated.has(lower))) {
      delete req.headers[key];
      continue;
    }
    if (
      EXACT_STRIP_HEADERS.has(lower) ||
      lower.startsWith('x-forwarded-') ||
      lower.startsWith('x-user-')
    ) {
      delete req.headers[key];
    }
  }

  // Reconstruct only verified forwarding metadata from validated connection context.
  const verifiedClientIp = (req as any).clientIpFull || getClientIpFull(req);
  const verifiedProto = req.protocol || 'http';
  const requestId = (req as any).requestId || getOrSetRequestId(req);

  req.headers['x-forwarded-for'] = verifiedClientIp;
  req.headers['x-real-ip'] = verifiedClientIp;
  req.headers['x-forwarded-proto'] = verifiedProto;
  req.headers['x-request-id'] = requestId;
  req.headers['x-shielded-by'] = 'AegisGate-Core';

  const rawBuf: Buffer | undefined = (req as any).rawBodyBuffer;
  if (rawBuf && rawBuf.length > 0) {
    req.headers['content-length'] = String(rawBuf.length);
    delete req.headers['transfer-encoding'];
  } else if (rawBuf && rawBuf.length === 0) {
    delete req.headers['transfer-encoding'];
  }

  next();
}

export function createApp(appOptions?: CreateAppOptions): express.Express {
  const app = express();
  const validateFn = appOptions?.testValidateTarget ?? validateTargetUrl;
  const httpAgent = appOptions?.testHttpAgent ?? ssrfHttpAgent;
  const httpsAgent = appOptions?.testHttpsAgent ?? ssrfHttpsAgent;
  const allowedOrigins = getAllowedCorsOrigins();

  // R44: Capture monotonic arrival timestamp before request-processing middleware.
  // Latency is recorded ONLY after successful data-plane authentication and normal completion.
  app.use((req: Request, _res: Response, next: NextFunction): void => {
    (req as any)._reqStartHr = process.hrtime.bigint();
    next();
  });

  // R21: Apply the dashboard's strict credentialed CORS allowlist ONLY to control-plane/reserved routes.
  const controlPlaneCors = cors({
    origin: (origin, callback) => {
      if (!origin) {
        callback(null, true);
        return;
      }
      callback(null, allowedOrigins.has(origin));
    },
    credentials: true,
    exposedHeaders: ['Retry-After', 'X-Request-Id', 'X-Shielded-By']
  });

  app.use((req: Request, res: Response, next: NextFunction): void => {
    const rawUrl = req.originalUrl || req.url || '';
    // R49: Do not let automatic CORS preflight handling bypass health endpoint method restrictions.
    if (isReservedNamespacePath(rawUrl) && !isHealthPath(rawUrl)) {
      controlPlaneCors(req, res, next);
      return;
    }
    next();
  });

  app.use(requestIdMiddleware);

  app.use((req: Request, _res: Response, next: NextFunction): void => {
    const fullIp = getClientIpFull(req);
    (req as any).clientIpFull = fullIp;
    (req as any).clientIp = getClientIp(req);
    next();
  });

  // Reject ambiguous/encoded traversal paths before routing or proxying.
  app.use((req: Request, res: Response, next: NextFunction): void => {
    if (isAmbiguousPath(req.originalUrl || req.url || '')) {
      sendGatewayError(res, 400, 'bad_request', req);
      return;
    }
    next();
  });

  // Phase 7B: Lightweight unauthenticated liveness & readiness endpoints.
  // Reserved BEFORE IP jail, rate limiter, body parser, telemetry, and latency tracking.
  const lifecycle = appOptions?.lifecycle;
  app.use((req: Request, res: Response, next: NextFunction): void => {
    const rawUrl = req.originalUrl || req.url || '';
    if (!isHealthPath(rawUrl)) {
      next();
      return;
    }

    res.setHeader('Cache-Control', 'no-store');
    const normalized = normalizeRoutePath(rawUrl);

    if (normalized !== '/livez' && normalized !== '/readyz') {
      res.status(404).json({ status: 'not_found' });
      return;
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.setHeader('Allow', 'GET, HEAD');
      res.status(405).json({ status: 'method_not_allowed' });
      return;
    }

    // R49: Reject unexpected or oversized health request bodies without reading unbounded data,
    // and close the socket cleanly so incomplete requests cannot linger on keep-alive connections.
    const rejectHealthFraming = (status: number, body: { status: string }) => {
      res.setHeader('Connection', 'close');
      res.shouldKeepAlive = false;
      res.status(status).json(body);
      res.once('finish', () => {
        if (req.socket && !req.socket.destroyed) {
          req.socket.destroy();
        }
      });
    };
    const hasTransferEncoding = Boolean(req.headers['transfer-encoding']);
    const rawContentLength = req.headers['content-length'];
    if (hasTransferEncoding) {
      rejectHealthFraming(400, { status: 'bad_request' });
      return;
    }
    if (rawContentLength !== undefined) {
      const lenStr = Array.isArray(rawContentLength) ? rawContentLength[0] : rawContentLength;
      if (!/^\d+$/.test((lenStr || '').trim())) {
        rejectHealthFraming(400, { status: 'bad_request' });
        return;
      }
      if (Number((lenStr || '').trim()) > 0) {
        rejectHealthFraming(413, { status: 'payload_too_large' });
        return;
      }
    }

    if (normalized === '/livez') {
      res.status(200).json({ status: 'alive' });
      return;
    }

    if (!lifecycle) {
      res.status(200).json({ status: 'ready' });
      return;
    }

    void lifecycle.getReadiness()
      .then((result) => {
        if (result.ready) {
          res.status(200).json({ status: 'ready', checks: result.checks });
        } else {
          res.status(503).json({ status: 'not_ready', checks: result.checks });
        }
      })
      .catch(() => {
        res.status(503).json({ status: 'not_ready' });
      });
  });

  // Phase 7B: During initialization or shutdown, do not present regular routes as operational.
  if (lifecycle) {
    app.use((req: Request, res: Response, next: NextFunction): void => {
      if (!lifecycle.isInitialized() || lifecycle.isShuttingDown()) {
        res.setHeader('Cache-Control', 'no-store');
        sendGatewayError(res, 503, 'service_unavailable', req, { skipTelemetry: true });
        return;
      }
      next();
    });
  }

  // R19: Inexpensive framing and announced-size checks BEFORE Redis/DB dependency calls.
  app.use(ingressFramingCheckMiddleware);
  app.use(ipJailMiddleware);
  app.use(rateLimiter);
  app.use(ingressBodyMiddleware);

  app.use('/api/v1/auth', authRouter);
  app.use('/api/v1/projects', projectsRouter);
  app.use('/api/v1/analytics', analyticsRouter);
  app.use('/api/v1/users', usersRouter);
  app.use('/api/v1/admin', adminRouter);

  // Legacy demo routes: strictly local stubs.
  app.all(
    '/api/v1/payments',
    authenticateAndAuthorize(['operator']),
    securityFilter,
    (_req: Request, res: Response) => {
      res.status(200).json({
        status: 'success',
        demo: true,
        message: 'Legacy payments demo stub (external proxy disabled).',
        data: []
      });
    }
  );

  // Reserve control-plane and demo namespaces so unmatched routes never fall through to the tenant proxy.
  app.use([...RESERVED_NAMESPACE_PREFIXES], (req: Request, res: Response): void => {
    const requestId = getOrSetRequestId(req, res);
    res.status(404).json({
      error: 'not_found',
      requestId
    });
  });

  const validateResolvedTarget = (req: Request, res: Response, next: NextFunction): void => {
    const targetUrl = String((req as any).targetUrl || '');
    if (!targetUrl) {
      sendGatewayError(res, 503, 'upstream_unavailable', req);
      return;
    }

    const ssrfCheck = validateFn(targetUrl);
    if (!ssrfCheck.valid) {
      console.warn(`[SSRF Guard Rejected Target]: ${ssrfCheck.reason}`);
      sendGatewayError(res, 503, 'upstream_unavailable', req);
      return;
    }

    (req as any).targetUrl = ssrfCheck.canonicalUrl || targetUrl;
    next();
  };

  // Phase 4: Build DNS options for pre-hit cache validation (strictly public-only in production).
  const cacheDnsOptions: SafeLookupOptions | undefined = appOptions?.testDnsOptions;

  app.use(
    '/',
    resolveProjectMiddleware,
    // Phase 7A (A09/R44): Record total request latency (including prior middleware, API-key resolution,
    // ingress, and upstream work) ONLY for completed authenticated data-plane requests.
    (req: Request, res: Response, next: NextFunction) => {
      const startHr: bigint | undefined = (req as any)._reqStartHr;
      res.on('finish', () => {
        if (!res.writableFinished || startHr === undefined) return;
        const durationMs = Number(process.hrtime.bigint() - startHr) / 1_000_000;
        latencyTracker.record(durationMs);
      });
      next();
    },
    // R30: Enforce downstream private, no-store on ALL authenticated data-plane responses (including local errors).
    (_req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'private, no-store');
      next();
    },
    tenantRateLimiter,
    validateResolvedTarget,
    securityFilter,
    createResponseCacheMiddleware({ dnsOptions: cacheDnsOptions }),
    createCircuitBreakerMiddleware(),
    sanitizeOutboundProxyHeaders,
    (req: Request, res: Response) => {
      forwardToUpstream(req, res, { httpAgent, httpsAgent });
    }
  );

  app.use((req: Request, res: Response): void => {
    const requestId = getOrSetRequestId(req, res);
    res.status(404).json({
      error: 'not_found',
      requestId
    });
  });

  return app;
}

export interface StartedGateway {
  server: http.Server;
  lifecycle: GatewayLifecycle;
  config: RuntimeConfig;
  shutdown(reason?: string): Promise<{ ok: boolean; errors: string[] }>;
}

async function waitForRedisReady(timeoutMs: number): Promise<void> {
  if (redisClient.status === 'wait') {
    await redisClient.connect();
  }
  if (redisClient.status === 'ready') {
    const pong = await redisClient.ping();
    if (pong === 'PONG') return;
  }
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (redisClient.status === 'ready') {
      try {
        const pong = await redisClient.ping();
        if (pong === 'PONG') return;
      } catch {
        // retry until deadline
      }
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Redis did not become ready before startup deadline.');
}

async function runWithDeadline<T>(work: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | null = null;
  try {
    return await Promise.race([
      work,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${timeoutMs}ms.`)), timeoutMs);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function createGracefulShutdown(
  server: http.Server,
  lifecycle: GatewayLifecycle,
  shutdownTimeoutMs: number,
  hooks?: {
    shutdownQueueFn?: (remainingMs: number) => Promise<void>;
    destroyAgentsFn?: () => void;
    disconnectRedisFn?: () => Promise<void>;
    disconnectMongoFn?: () => Promise<void>;
  }
): () => Promise<{ ok: boolean; errors: string[] }> {
  let shutdownPromise: Promise<{ ok: boolean; errors: string[] }> | null = null;

  return () => {
    if (shutdownPromise) return shutdownPromise;

    shutdownPromise = (async () => {
      // R48: Single shared absolute deadline — never allocate extra wait time once expired.
      const deadline = Date.now() + Math.max(100, shutdownTimeoutMs);
      const remainingMs = () => deadline - Date.now();
      const errors: string[] = [];

      const runBounded = async (label: string, fn: (budgetMs: number) => Promise<void>): Promise<void> => {
        const budget = remainingMs();
        if (budget <= 0) {
          errors.push(`${label}:deadline_exceeded`);
          return;
        }
        try {
          await runWithDeadline(fn(budget), budget, label);
        } catch (err: any) {
          errors.push(`${label}:${err?.name || 'Error'}`);
        }
      };

      // 1. Mark readiness unavailable immediately.
      lifecycle.markShuttingDown();
      lifecycle.stopRefresh();

      // 2-4. Stop accepting new connections, close idle ones, drain in-flight within shared deadline.
      try {
        const closePromise = new Promise<void>((resolve, reject) => {
          server.close((err) => {
            if (err && (err as any).code !== 'ERR_SERVER_NOT_RUNNING') reject(err);
            else resolve();
          });
        });
        server.closeIdleConnections?.();

        const drainBudget = Math.floor(Math.max(0, remainingMs()) * 0.6);
        if (drainBudget <= 0) {
          errors.push('http_drain_timeout');
          server.closeAllConnections?.();
        } else {
          let drainTimer: NodeJS.Timeout | null = null;
          try {
            await Promise.race([
              closePromise,
              new Promise<void>((resolve) => {
                drainTimer = setTimeout(() => {
                  errors.push('http_drain_timeout');
                  server.closeAllConnections?.();
                  resolve();
                }, drainBudget);
              })
            ]);
          } finally {
            if (drainTimer) clearTimeout(drainTimer);
          }
        }
      } catch (err: any) {
        errors.push(`http_close:${err?.name || 'Error'}`);
      }

      // 5. Shut down telemetry publisher within remaining global deadline.
      const queueFn = hooks?.shutdownQueueFn ?? shutdownQueue;
      await runBounded('queue_shutdown', (budget) => queueFn(budget));

      // 6. Destroy dedicated upstream HTTP/HTTPS agents.
      try {
        if (hooks?.destroyAgentsFn) {
          hooks.destroyAgentsFn();
        } else {
          ssrfHttpAgent.destroy();
          ssrfHttpsAgent.destroy();
        }
      } catch (err: any) {
        errors.push(`agents_destroy:${err?.name || 'Error'}`);
      }

      // 7. Disconnect Redis and MongoDB within remaining global deadline.
      await runBounded('redis_disconnect', async () => {
        if (hooks?.disconnectRedisFn) {
          await hooks.disconnectRedisFn();
        } else if (redisClient.status === 'ready' || redisClient.status === 'connect') {
          await redisClient.quit().then(() => undefined);
        } else {
          redisClient.disconnect(false);
        }
      });
      if (errors.some((e) => e.startsWith('redis_disconnect:'))) {
        try { redisClient.disconnect(false); } catch { /* already closed */ }
      }

      await runBounded('mongo_disconnect', async () => {
        if (hooks?.disconnectMongoFn) {
          await hooks.disconnectMongoFn();
        } else if (mongoose.connection.readyState !== 0) {
          await mongoose.disconnect();
        }
      });

      return { ok: errors.length === 0, errors };
    })();

    return shutdownPromise;
  };
}

export async function startServer(options?: {
  lifecycle?: GatewayLifecycle;
  onShutdownReady?: (shutdown: () => Promise<{ ok: boolean; errors: string[] }>) => void;
}): Promise<StartedGateway> {
  // Validate critical configuration BEFORE binding the HTTP listener or touching dependencies.
  const config = validateRuntimeConfig(process.env);
  const lifecycle = options?.lifecycle ?? createGatewayLifecycle({ initiallyInitialized: false });
  if (lifecycle.isShuttingDown()) {
    throw new Error('FATAL: Gateway shutdown initiated before startup.');
  }
  const app = createApp({ lifecycle });

  const server = http.createServer(app);
  // Make the bounded shutdown controller available IMMEDIATELY after creating the HTTP server,
  // before binding or waiting on MongoDB/Redis/RabbitMQ initialization.
  const shutdown = createGracefulShutdown(server, lifecycle, config.shutdownTimeoutMs);
  options?.onShutdownReady?.(shutdown);

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(config.port, () => resolve());
  });

  if (lifecycle.isShuttingDown()) {
    await shutdown();
    throw new Error('FATAL: Gateway shutdown initiated during startup.');
  }

  console.log(`=================================================`);
  console.log(`🛡️  AegisGate Core Proxy Server listening on port: ${config.port}`);
  console.log(`🔐 Dynamic SaaS Multi-Tenant Routing & Edge Auth Engaged`);
  console.log(`⚡ PRD v2.1 Hardened Pipeline Active (initializing dependencies)`);
  console.log(`=================================================`);

  const startupDeadline = Date.now() + config.startupTimeoutMs;
  const remainingStartupMs = () => startupDeadline - Date.now();

  try {
    if (config.mongoUri) {
      const budget = remainingStartupMs();
      if (budget <= 0) throw new Error('Startup deadline exceeded before MongoDB connection.');
      await runWithDeadline(
        mongoose.connect(config.mongoUri, {
          serverSelectionTimeoutMS: Math.min(5_000, budget),
          connectTimeoutMS: Math.min(5_000, budget),
          socketTimeoutMS: 10_000,
          waitQueueTimeoutMS: 5_000,
          maxPoolSize: 20
        }),
        budget,
        'MongoDB initial connection'
      );
      console.log('💾 Connected to MongoDB dedicated AegisGate database.');
    }

    if (lifecycle.isShuttingDown()) {
      await shutdown();
      throw new Error('Gateway shutdown initiated during startup.');
    }

    if (config.isProduction || config.redisUrl) {
      const budget = remainingStartupMs();
      if (budget <= 0) throw new Error('Startup deadline exceeded before Redis readiness.');
      await runWithDeadline(waitForRedisReady(budget), budget, 'Redis readiness');
    }

    if (lifecycle.isShuttingDown()) {
      await shutdown();
      throw new Error('Gateway shutdown initiated during startup.');
    }

    const qBudget = remainingStartupMs();
    if (qBudget <= 0) throw new Error('Startup deadline exceeded before RabbitMQ initialization.');
    await runWithDeadline(initQueue(), qBudget, 'RabbitMQ publisher initialization');

    if (lifecycle.isShuttingDown()) {
      await shutdown();
      throw new Error('Gateway shutdown initiated during startup.');
    }

    lifecycle.markInitialized();
    lifecycle.startRefresh();
  } catch (err: any) {
    console.error('❌ Gateway startup initialization failed:', err?.name || 'Error');
    await shutdown().catch(() => {});
    throw new Error('FATAL: Gateway failed to initialize required dependencies.');
  }

  return { server, lifecycle, config, shutdown };
}

const isDirectExecution = (() => {
  if (!process.argv[1]) return false;
  try {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectExecution) {
  // R48: Register signal handlers BEFORE asynchronous initialization begins.
  const lifecycle = createGatewayLifecycle({ initiallyInitialized: false });
  let shutdownFn: (() => Promise<{ ok: boolean; errors: string[] }>) | null = null;
  let signalHandled = false;

  const handleSignal = (signal: string) => {
    if (signalHandled) return;
    signalHandled = true;
    lifecycle.markShuttingDown();
    lifecycle.stopRefresh();
    console.log(`Received ${signal}; initiating graceful shutdown...`);
    if (shutdownFn) {
      void shutdownFn()
        .then((result) => {
          if (!result.ok) {
            console.error('Gateway shutdown completed with errors:', result.errors.join(', '));
            process.exit(1);
          }
          process.exit(0);
        })
        .catch(() => process.exit(1));
    } else {
      // Shutdown triggered before listener/server bound; release resources cleanly.
      try { ssrfHttpAgent.destroy(); } catch { /* ignore */ }
      try { ssrfHttpsAgent.destroy(); } catch { /* ignore */ }
      try { redisClient.disconnect(false); } catch { /* ignore */ }
      void mongoose.disconnect().catch(() => {}).finally(() => process.exit(0));
    }
  };

  process.once('SIGTERM', () => handleSignal('SIGTERM'));
  process.once('SIGINT', () => handleSignal('SIGINT'));

  startServer({
    lifecycle,
    onShutdownReady: (s) => {
      shutdownFn = s;
      if (signalHandled) {
        void s()
          .then((result) => process.exit(result.ok ? 0 : 1))
          .catch(() => process.exit(1));
      }
    }
  })
    .then(({ shutdown }) => {
      shutdownFn = shutdown;
      if (signalHandled) {
        void shutdown()
          .then((result) => process.exit(result.ok ? 0 : 1))
          .catch(() => process.exit(1));
      }
    })
    .catch((err: any) => {
      console.error(err?.message || 'FATAL: Gateway failed to start.');
      process.exit(1);
    });
}
